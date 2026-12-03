#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for server-level 'status_zone' with respect to virtual host selection:
# the zone of the default server catches the requests which match no named
# server, a server without status_zone reports nothing (except an explicitly
# configured location zone), and named servers get their own zones.
#
# Over TLS, the handshake statistics are attributed at handshake time (by SNI,
# or to the default server without SNI), while request accounting follows the
# Host header which may select another server on the same listen socket.

###############################################################################

use warnings;
use strict;

use Test::Deep qw/cmp_deeply/;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::API qw/%STATUS_ZONES fill_status_zone check_status_zone wait_zone/;
use Test::Nginx;
use Test::Nginx::Stream qw/stream/;
use Test::Utils qw/get_json getconn read_http_header/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_api http_ssl rewrite sni socket_ssl_sni/)
	->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;

        location /status/ {
            api /status/;
        }
    }

    # plain HTTP, named server vs. default server

    server {
        listen 127.0.0.1:8081 default_server;
        status_zone dft;

        location / {
            return 200;
        }
    }

    server {
        listen 127.0.0.1:8081;
        server_name site.t;

        status_zone zone_a;

        location / {
            return 200;
        }
    }

    # default server without a zone, location zone only

    server {
        listen 127.0.0.1:8082 default_server;

        location /loc/ {
            status_zone loc_dft;
            return 200;
        }

        location / {
            return 200;
        }
    }

    server {
        listen 127.0.0.1:8082;
        server_name other.t;

        status_zone zone_b;

        location / {
            return 200;
        }
    }

    # TLS: default server with a zone, named server with a variable zone

    server {
        listen 127.0.0.1:8083 ssl default_server;
        status_zone dft_tls;

        ssl_protocols TLSv1.2;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        location / {
            return 200;
        }
    }

    server {
        listen 127.0.0.1:8083 ssl;
        server_name named.t;

        status_zone $host zone=nh:5;

        ssl_protocols TLSv1.2;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        location / {
            return 200;
        }
    }
}

EOF

$t->prepare_ssl();

###############################################################################

$t->plan(7);

$t->run();

###############################################################################

subtest 'check initial state' => sub {
	fill_status_zone('server', $_, {ssl => undef}) for qw(dft zone_a zone_b);
	fill_status_zone('server', $_) for qw(dft_tls nh);
	fill_status_zone('location', 'loc_dft');

	my $got = get_json('/status/http/');
	for my $type (qw(server location)) {
		cmp_deeply($got->{$type . '_zones'}, $STATUS_ZONES{$type},
			"$type zones - initial state");
	}
};

# plain HTTP: virtual host selection by Host header

subtest 'named server by host' => sub {
	http_get_host(8081, 'site.t');
	http_get_host(8081, 'SITE.T');               # case-insensitive match
	http_get_host(8081, 'site.t:' . port(8081)); # port is stripped for match

	wait_zone('server', 'zone_a', 3);

	check_status_zone('server', 'zone_a', get_json('/status/http/'),
		{requests => {total => 3}, ssl => undef});
};

subtest 'default server by host' => sub {
	http_get_host(8081, 'unknown.t');

	# HTTP/1.0 without a Host header is served by the default server
	like(http("GET / HTTP/1.0\r\n\r\n",
		PeerAddr => '127.0.0.1', PeerPort => port(8081)),
		qr{^HTTP/1\.[01] 200}, 'http/1.0 without host');

	# HTTP/1.1 without a Host header is rejected with 400, still counted
	my $s = getconn('127.0.0.1', port(8081));
	print $s "GET / HTTP/1.1\r\n\r\n";

	like(read_http_header($s), qr{^HTTP/1\.1 400},
		'http/1.1 without host - 400');

	close $s;

	wait_zone('server', 'dft', 3);

	check_status_zone('server', 'dft', get_json('/status/http/'),
		{
			requests  => {total => 3},
			responses => {200 => 2, 400 => 1},
			ssl       => undef
		}
	);
};

# a server without status_zone: nothing is accounted, except the location
# zone of /loc/

subtest 'no zone in default server' => sub {
	my $before = get_json('/status/http/server_zones/');

	http_get_host(8082, 'unknown.t');          # default, location /
	http_get_host(8082, 'unknown.t', '/loc/'); # default, location zone

	my $s = getconn('127.0.0.1', port(8082));
	print $s "GET / HTTP/1.1\r\n\r\n"; # 400, still no zone
	close $s;

	wait_zone('location', 'loc_dft', 1);

	my $got = get_json('/status/http/');

	# no new server zones appeared, and the known ones didn't change

	cmp_deeply([sort keys %{ $got->{server_zones} }],
		[sort keys %{ $before }], 'no new server zones');

	check_status_zone('server', 'dft', $got,
		{
			requests  => {total => 3},
			responses => {200 => 2, 400 => 1},
			ssl       => undef
		}
	);

	check_status_zone('location', 'loc_dft', $got,
		{requests => {total => 1}});
};

subtest 'named server, port with no default zone' => sub {
	http_get_host(8082, 'other.t');

	wait_zone('server', 'zone_b', 1);

	check_status_zone('server', 'zone_b', get_json('/status/http/'),
		{requests => {total => 1}, ssl => undef});
};

# TLS: handshake accounting by SNI, request accounting by Host header

subtest 'tls handshake attribution' => sub {
	# SNI named.t: the handshake lands on the key node 'named.t'
	# ($host evaluated at handshake time falls back to server_name);
	# two keepalive requests on Host named.t match the named server
	tls_requests(8083, 'named.t', ['named.t', 'named.t']);

	# SNI named.t, but Host other.t selects the *default* server for the
	# request (Host wins over SNI), then Host named.t selects the named
	# server again on the same connection
	tls_requests(8083, 'named.t', ['other.t', 'named.t']);

	# a TLS connection with SNI but no requests at all
	tls_requests(8083, 'named.t', []);

	# no SNI: the handshake is accounted to the default server zone;
	# Host named.t still selects the named server for the request
	tls_requests(8083, undef, ['named.t']);

	# no SNI, Host matches nothing: default server for both handshake
	# and request
	tls_requests(8083, undef, ['whatever.t']);

	# an uppercase Host is lowercased into the same key node
	tls_requests(8083, undef, ['WHATEVER.T']);

	wait_zone('server', 'named.t', 4);
	wait_zone('server', 'dft_tls', 3);

	my $got = get_json('/status/http/');

	# 'named.t' node: 4 requests (two keepalive on SNI connection, one
	# after a Host re-match on the same connection, one on a connection
	# without SNI), handshakes of the 3 connections with SNI named.t
	check_status_zone('server', 'named.t', $got,
		{requests => {total => 4}, ssl => {handshaked => 3}});

	# head node of the variable zone stays zero
	check_status_zone('server', 'nh', $got);

	# default server zone: the Host other.t, whatever.t and WHATEVER.T
	# requests (Host wins over SNI), handshakes of the three connections
	# without SNI; the uppercase Host is lowercased for matching
	check_status_zone('server', 'dft_tls', $got,
		{requests => {total => 3}, ssl => {handshaked => 3}});
};

subtest 'check final state' => sub {
	my $got = get_json('/status/http/');
	for my $type (qw(server location)) {
		cmp_deeply($got->{$type . '_zones'}, $STATUS_ZONES{$type},
			"$type zones - final state");
	}
};

###############################################################################

sub http_get_host {
	my ($port, $host, $uri) = @_;

	my $s = getconn('127.0.0.1', port($port));
	print $s "GET " . ($uri // '/') . " HTTP/1.1\r\nHost: $host\r\n"
		. "Connection: close\r\n\r\n";

	my $buf = read_http_header($s);
	close $s;

	return $buf;
}

sub tls_requests {
	my ($port, $sni, $hosts) = @_;

	my $s = stream(PeerAddr => '127.0.0.1', PeerPort => port($port),
		SSL => 1, (defined $sni ? (SSL_hostname => $sni) : ()));

	my $sock = $s->socket();

	my $n = scalar @{ $hosts };
	for my $i (1 .. $n) {
		my $last = $i == $n ? 'close' : 'keep-alive';

		print $sock "GET /r$i HTTP/1.1\r\nHost: $hosts->[$i - 1]\r\n"
			. "Connection: $last\r\n\r\n";

		read_http_header($sock);
	}

	close $sock;
}

###############################################################################
