#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for server-level 'status_zone' request accounting across all
# HTTP protocol variants: HTTP/1.0, HTTP/1.1 (single, keepalive, pipelined),
# HTTP/2 cleartext (h2c, single and multiplexed), HTTP/2 over TLS with ALPN
# (TLSv1.3, with and without SNI), and HTTP/3.
#
# The point is to pin down that requests are accounted per-request (not per
# connection), that TLS variants add handshake counters only once per
# connection, and that plain-transport zones carry no 'ssl' block.

###############################################################################

use warnings;
use strict;

use Test::Deep qw/cmp_deeply/;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::API qw/%STATUS_ZONES fill_status_zone check_status_zone wait_zone/;
use Test::Nginx;
use Test::Nginx::HTTP2;
use Test::Nginx::HTTP3;
use Test::Nginx::Stream qw/stream/;
use Test::Utils qw/get_json getconn wait_for/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_api http_ssl http_v2 http_v3 rewrite/)
	->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    http2 on;

    server {
        listen 127.0.0.1:8080;

        location /status/ {
            api /status/;
        }
    }

    # HTTP/1.0, HTTP/1.1 (single, keepalive, pipelined)
    server {
        listen 127.0.0.1:8081;
        status_zone plain;

        location / {
            return 200;
        }
    }

    # HTTP/2 cleartext (h2c)
    server {
        listen 127.0.0.1:8084;
        status_zone h2c_zone;

        location / {
            return 200;
        }
    }

    # HTTP/1.1 over TLSv1.2, keepalive
    server {
        listen 127.0.0.1:8082 ssl;
        status_zone tls12;

        ssl_protocols TLSv1.2;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        location / {
            return 200;
        }
    }

    # HTTP/2 over TLSv1.3 via ALPN, with and without SNI
    server {
        listen 127.0.0.1:8083 ssl;
        status_zone tls13;

        ssl_protocols TLSv1.3;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        location / {
            return 200;
        }
    }

    # HTTP/3 over QUIC
    server {
        listen 127.0.0.1:%%PORT_8984_UDP%% quic;
        status_zone quic;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        location / {
            return 200;
        }
    }

    # requests.processing accounting: response trickled at 1 byte/s
    server {
        listen 127.0.0.1:8085;
        status_zone slow;

        location / {
            limit_rate 1;
            return 200 "slow body payload slow body payload slow body payload slow body payload x";
        }
    }
}

EOF

$t->prepare_ssl();

###############################################################################

my %test_cases = (
	'http1'         => \&test_http1,
	'h2c'           => \&test_h2c,
	'tls keepalive' => \&test_tls_keepalive,
	'h2 alpn'       => \&test_h2_alpn,
	'h3'            => \&test_h3,
	'processing'    => \&test_processing,
);

$t->plan(scalar(keys %test_cases) + 2);
$t->run();

subtest 'check initial state' => sub {
	fill_status_zone('server', $_, {ssl => undef}) for qw(plain h2c_zone slow);
	fill_status_zone('server', $_) for qw(tls12 tls13 quic);

	my $got = get_json('/status/http/');
	for my $type (qw(server location)) {
		cmp_deeply($got->{$type . '_zones'}, $STATUS_ZONES{$type},
			"$type zones - initial state");
	}
};

$t->run_tests(\%test_cases);

subtest 'check final state' => sub {
	my $got = get_json('/status/http/');
	for my $type (qw(server location)) {
		cmp_deeply($got->{$type . '_zones'}, $STATUS_ZONES{$type},
			"$type zones - final state");
	}
};

###############################################################################

sub test_http1 {
	my $p = port(8081);

	# HTTP/1.0 (no Host header required), connection closed after it
	like(http("GET / HTTP/1.0\r\n\r\n",
		PeerAddr => '127.0.0.1', PeerPort => $p),
		qr{^HTTP/1\.[01] 200}, 'http/1.0 request');

	# HTTP/1.1, single request with explicit Connection: close
	like(http("GET / HTTP/1.1\nHost: localhost\nConnection: close\r\n\r\n",
		PeerAddr => '127.0.0.1', PeerPort => $p),
		qr{^HTTP/1\.1 200}, 'http/1.1 request');

	# HTTP/1.1 keepalive: two requests on a single connection must
	# contribute two requests to the zone

	my $s = getconn('127.0.0.1', $p);

	print $s "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
	like(read_http_header($s), qr{^HTTP/1\.1 200},
		'http/1.1 keepalive request 1');

	print $s "GET /extra HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n";
	like(read_http_header($s), qr{^HTTP/1\.1 200},
		'http/1.1 keepalive request 2');

	# HTTP/1.1 pipelined: two requests in a single write

	$s = getconn('127.0.0.1', $p);

	print $s "GET /p1 HTTP/1.1\r\nHost: localhost\r\n\r\n"
		. "GET /p2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

	my $all = do { local $/; <$s> };
	is(() = $all =~ m{^HTTP/1\.1 200}mg, 2, 'http/1.1 pipelined responses');

	close $s;

	wait_zone('server', 'plain', 6);

	# 6 requests over 4 connections: per-request accounting
	check_status_zone('server', 'plain', get_json('/status/http/'),
		{requests => {total => 6}, ssl => undef});
}

sub test_h2c {
	my $s = Test::Nginx::HTTP2->new(port(8084));
	my $sid = $s->new_stream({path => '/one'});
	check_streams_ok($s, [$sid], 'h2c single stream');

	$s = Test::Nginx::HTTP2->new(port(8084));
	my @sids = map { $s->new_stream({path => "/mux$_"}) } 1 .. 3;
	check_streams_ok($s, \@sids, 'h2c multiplexed streams');

	wait_zone('server', 'h2c_zone', 4);

	# 1 + 3 streams over 2 connections, still no 'ssl' block on the zone
	check_status_zone('server', 'h2c_zone', get_json('/status/http/'),
		{requests => {total => 4}, ssl => undef});
}

sub test_tls_keepalive {
	my $t = shift;

	plan(skip_all => 'no IO::Socket::SSL library')
		unless $t->has_feature('socket_ssl');

	my $s = stream(PeerAddr => '127.0.0.1', PeerPort => port(8082), SSL => 1);
	my $sock = $s->socket();

	print $sock "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
	like(read_http_header($sock), qr{^HTTP/1\.1 200},
		'https/1.1 keepalive request 1');

	print $sock "GET /extra HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n";
	like(read_http_header($sock), qr{^HTTP/1\.1 200},
		'https/1.1 keepalive request 2');

	close $sock;

	wait_zone('server', 'tls12', 2);

	# two requests, exactly one handshake on a single TLS connection
	check_status_zone('server', 'tls12', get_json('/status/http/'),
		{requests => {total => 2}, ssl => {handshaked => 1}});
}

sub test_h2_alpn {
	my $t = shift;

	plan(skip_all => 'no ALPN support in IO::Socket::SSL')
		unless $t->has_feature('socket_ssl_alpn');

	plan(skip_all => 'no SNI support')
		if !$t->has_feature('socket_ssl_sni') || !$t->has_module('sni');

	# one stream on a connection with SNI

	my $s = h2_alpn_connect(8083, 'localhost');
	my $sid = $s->new_stream({path => '/one'});
	check_streams_ok($s, [$sid], 'h2/tls1.3 single stream');

	# two multiplexed streams on a single connection

	$s = h2_alpn_connect(8083, 'localhost');
	my @sids = map { $s->new_stream({path => "/mux$_"}) } 1 .. 2;
	check_streams_ok($s, \@sids, 'h2/tls1.3 multiplexed streams');

	# h2 over TLS with ALPN but without SNI goes to the same (default) server

	$s = h2_alpn_connect(8083);
	$sid = $s->new_stream({path => '/no-sni'});
	check_streams_ok($s, [$sid], 'h2/tls1.3 without sni');

	wait_zone('server', 'tls13', 4);

	# 1 + 2 + 1 requests over 3 connections
	check_status_zone('server', 'tls13', get_json('/status/http/'),
		{requests => {total => 4}, ssl => {handshaked => 3}});
}

sub test_h3 {
	my $t = shift;

	plan(skip_all => 'no CryptX library')
		unless $t->has_feature('cryptx');

	plan(skip_all => 'no SNI support')
		unless $t->has_module('sni');

	my $s = Test::Nginx::HTTP3->new(8984, sni => 'localhost');

	my $sid = $s->new_stream();
	check_streams_ok($s, [$sid], 'h3 single stream');

	$s = Test::Nginx::HTTP3->new(8984, sni => 'localhost');
	my @sids = map { $s->new_stream() } 1 .. 3;
	check_streams_ok($s, \@sids, 'h3 multiplexed streams');

	wait_zone('server', 'quic', 4);

	# 1 + 3 requests over 2 connections
	check_status_zone('server', 'quic', get_json('/status/http/'),
		{requests => {total => 4}, ssl => {handshaked => 2}});
}

sub test_processing {
	my $s = stream('127.0.0.1:' . port(8085));
	$s->write(
		"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");

	# read a piece of the throttled response, leave the rest pending
	$s->read(read_timeout => 5);

	wait_for(sub {
		get_json('/status/http/server_zones/slow/requests/processing') == 1;
	}, 'processing is 1');

	# a client aborted mid-response is still counted as a request with
	# a (partially) sent 200 response
	undef $s;

	wait_zone('server', 'slow', 1);

	check_status_zone('server', 'slow', get_json('/status/http/'),
		{requests => {total => 1}, ssl => undef});
}

###############################################################################

sub read_http_header {
	my ($s) = @_;

	my $buf = '';
	while ($buf !~ /\r\n\r\n$/s) {
		my $r = sysread($s, my $c, 4096);
		last if !defined($r) || $r == 0;
		$buf .= $c;
	}

	return $buf;
}

sub h2_alpn_connect {
	my ($port, $sni) = @_;

	my $s = http('', start => 1,
		PeerAddr => '127.0.0.1',
		PeerPort => port($port),
		SSL => 1,
		(defined $sni ? (SSL_hostname => $sni) : ()),
		SSL_alpn_protocols => ['h2']
	);

	return Test::Nginx::HTTP2->new($port, socket => $s);
}

sub check_streams_ok {
	my ($s, $sids, $name) = @_;

	my $frames = $s->read(all => [map { {sid => $_, fin => 1} } @{ $sids }]);

	my @headers = grep { $_->{type} eq 'HEADERS' } @{ $frames };
	is(scalar(@headers), scalar(@{ $sids }), "$name - response count");

	foreach my $f (@headers) {
		is($f->{headers}{':status'}, 200, "$name - status 200");
	}
}

###############################################################################
