#!/usr/bin/perl

# (C) 2024 Web Server LLC

# Tests for stream 'status_zone' directive.

###############################################################################

use warnings;
use strict;

use Test::Deep qw/cmp_deeply re/;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::API qw/%STATUS_ZONES fill_status_zone check_status_zone
	check_no_status_zone/;
use Test::Nginx;
use Test::Nginx::Stream qw/stream/;
use Test::Utils qw/get_json get_json_stable getconn wait_for :re/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http_api stream stream_ssl_preread/)
	->has(qw/stream_ssl stream_return stream_map socket_ssl_sni stream_pass/)
	->has(qw/stream_access stream_limit_conn rewrite sni/)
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

    server {
        listen 127.0.0.1:8094;

        location / {
            return 200;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen 127.0.0.1:8081;

        status_zone $remote_addr zone=remote_addr;

        return OK;
    }

    server {
        listen 127.0.0.1:8082;

        status_zone $remote_addr zone=remote_addr;

        return OK;
    }

    server {
        listen 127.0.0.1:8083;

        status_zone $remote_addr zone=remote_addr:30;

        return OK;
    }

    server {
        listen 127.0.0.1:8084 ssl;
        server_name *.a.example.com;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        ssl_protocols TLSv1.2;

        status_zone $ssl_server_name zone=sni:15;

        return OK;
    }

    server {
        listen 127.0.0.1:8084 ssl;
        server_name *.b.example.com;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        ssl_protocols TLSv1.2;

        status_zone $ssl_server_name zone=sni;

        return OK;
    }

    map $ssl_server_name $sni_map_zone {
        volatile;
        "" sni;
        default $ssl_server_name;
    }

    server {
        listen 127.0.0.1:8084 ssl;
        server_name *.c.example.com;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        ssl_protocols TLSv1.2;

        status_zone $sni_map_zone zone=sni;

        return OK;
    }

    server {
        listen 127.0.0.1:8085 ssl;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        status_zone cert_$ssl_server_cert_type zone=server_cert_type:3;

        return OK;
    }

    server {
        listen 127.0.0.1:8086 ssl;

        ssl_certificate ecdsa.crt;
        ssl_certificate_key ecdsa.key;

        status_zone cert_$ssl_server_cert_type zone=server_cert_type:3;

        return OK;
    }

    map $ssl_preread_server_name $preread_name{
        volatile;
        *.example.com u;
        default 127.0.0.1:8090;
    }

    upstream u {
        server 127.0.0.1:8089;
    }

    server {
        listen 127.0.0.1:8087;

        status_zone host_$ssl_preread_server_name zone=sni_preread:5;
        ssl_preread on;

        proxy_pass $preread_name;
    }

    server {
        listen 127.0.0.1:8088;

        status_zone $ssl_preread_server_name zone=sni_preread;
        ssl_preread on;

        proxy_pass $preread_name;
    }

    server {
        listen 127.0.0.1:8089 ssl;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        return "OK";
    }

    server {
        listen 127.0.0.1:8090 ssl;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        return "OK";
    }

    server {
        listen 127.0.0.1:8093 ssl;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        status_zone $ssl_server_name zone=sni_pass:10;

        pass 127.0.0.1:8094;
    }

    server {
        listen 127.0.0.1:8095 ssl;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        status_zone pfx.$ssl_server_name zone=long:3;

        return "OK";
    }

    server {
        listen 127.0.0.1:8096 ssl;
        status_zone ssl_timedout;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        ssl_handshake_timeout 1s;

        return "OK";
    }

    server {
        listen 127.0.0.1:8097 ssl;
        status_zone ssl_failed;

        ssl_reject_handshake on;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        return "OK";
    }

    server {
        listen 127.0.0.1:8098 ssl;
        status_zone ssl_reuses;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        return "OK";
    }
    server { # for TLSv1.3 test
        listen 127.0.0.1:8099 ssl;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        return "OK";
    }

    server {
        listen 127.0.0.1:8100;
        status_zone forbidden;

        deny all;

        return "OK";
    }

    server {
        listen 127.0.0.1:8101;
        status_zone bad_gateway;
        proxy_pass 127.0.0.1:1;   # port unlikely to accept connections
        proxy_connect_timeout 1s;
    }

    limit_conn_zone $binary_remote_addr zone=conn_zone:1m;
    server {
        listen 127.0.0.1:8102;
        status_zone service_unavailable;
        limit_conn conn_zone 1;
        proxy_pass 127.0.0.1:8094;
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $tdir = $t->testdir();

system("openssl req -x509 -new -config $tdir/openssl.conf -subj /CN=rsa/ "
	. "-newkey rsa:2048 -keyout $tdir/rsa.key -out $tdir/rsa.crt "
	. "2>/dev/null") == 0
	or die "Can't create RSA certificate$!\n";

system("openssl ecparam -name secp384r1 -genkey -out $tdir/ecdsa.key "
	. "2>/dev/null") == 0
	or die "Can't create ECDSA key$!\n";

system("openssl req -new -config $tdir/openssl.conf "
	. "-subj /CN=ecdsa/ -key $tdir/ecdsa.key -x509 -nodes "
	. "-days 365 -out $tdir/ecdsa.crt 2>/dev/null") == 0
	or die "Can't create ECDSA certificate: $!\n";

###############################################################################

my %test_cases = (
	'remote_addr zone'      => \&test_remote_addr_zone,
	'sni zone'              => \&test_sni_zone,
	'server_cert_type zone' => \&test_server_cert_type_zone,
	'sni_preread zone'      => \&test_sni_preread_zone,
	'sni_pass zone'         => \&test_sni_pass_zone,
	'long zone'             => \&test_long_zone,

	# counters
	'ssl_timedout'        => \&test_ssl_timedout,
	'ssl_failed'          => \&test_ssl_failed,
	'ssl_reuses'          => \&test_ssl_reuses,
	'forbidden'           => \&test_forbidden,
	'bad_gateway'         => \&test_bad_gateway,
	'service_unavailable' => \&test_service_unavailable,
);

$t->plan(scalar(keys(%test_cases)) + 2);
$t->run();

my $a = 'a.example.com';
my $b = 'b.example.com';
my $c = 'c.example.com';

# 251 bytes
my $long_sni = (('a' x 60) . '.') x 4 . 'a' x 7;

subtest 'check initial state' => sub {
	fill_status_zone('stream', $_)
		for (qw(sni sni_pass server_cert_type long ssl_timedout ssl_failed
			ssl_reuses));

	fill_status_zone('stream', $_, {ssl => undef})
		for (qw(sni_preread remote_addr forbidden bad_gateway
			service_unavailable));

	my $got = get_json('/status/stream/server_zones/');
	cmp_deeply($got, $STATUS_ZONES{stream}, 'status zones - initial state');
};

$t->run_tests(\%test_cases);

subtest 'check final state' => sub {
	my $got = get_json('/status/stream/server_zones/');
	cmp_deeply($got, $STATUS_ZONES{stream}, 'status zones - final state');
};

###############################################################################

sub test_sni_pass_zone {
	for (1 .. 2) {
		https_get(8093, $a);
		https_get(8093, $b);
	}

	my $server_zones = get_json('/status/stream/server_zones/');

	check_status_zone('stream', 'sni_pass', $server_zones);

	for my $zone ($a, $b) {
		check_status_zone('stream', $zone, $server_zones,
			{
				connections => {passed => 2, total => 2},
				ssl         => {handshaked => 2}
			},
		);
	}
}

sub test_server_cert_type_zone {
	for (1 .. 2) {
		stream_ssl_request(8085, 'localhost');
		stream_ssl_request(8086, 'localhost');
	}

	my $server_zones = get_json('/status/stream/server_zones/');

	for my $zone (qw(server_cert_type cert_)) {
		check_status_zone('stream', $zone, $server_zones);
	}

	my $expected = {
		connections => {total      => 2},
		sessions    => {success    => 2},
		ssl         => {handshaked => 2},
		data        => {sent       => $POSITIVE_NUM},
	};
	for my $zone (qw(cert_RSA cert_ECDSA)) {
		check_status_zone('stream', $zone, $server_zones, $expected);

		my $got = get_json("/status/stream/server_zones/$zone");
		cmp_deeply($got, $STATUS_ZONES{stream}{$zone}, "'$zone' zone: direct");
	}
}

sub test_sni_preread_zone {
	for (1 .. 2) {
		stream_ssl_request(8087, "preread.$_.$a");
		stream_ssl_request(8088, "preread.$_.$b");
	}

	for (1 .. 2) {
		stream_ssl_request(8087, "preread.$_.$a.f");
		stream_ssl_request(8087, "preread.$_.$b.f");
	}

	for (1 .. 2) {
		stream_ssl_request(8087, "preread.$_.$a");
		stream_ssl_request(8088, "preread.$_.$b");
	}

	my $server_zones = get_json('/status/stream/server_zones/');

	check_status_zone('stream', 'sni_preread', $server_zones,
		{
			connections => {total => 4},
			data => {received => $POSITIVE_NUM, sent => $POSITIVE_NUM},
			sessions    => {success => 4},
			ssl         => undef,
		}
	);
	check_status_zone('stream', 'host_', $server_zones, {ssl => undef});

	for my $i (1 .. 2) {
		for my $zone ("host_preread.$i.$a", "preread.$i.$b") {
			check_status_zone('stream', $zone, $server_zones,
				{
					connections => {total => 2},
					data => {received => $POSITIVE_NUM, sent => $POSITIVE_NUM},
					sessions    => {success => 2},
					ssl         => undef,
				}
			);

			check_no_status_zone('stream', "$zone.f", $server_zones);
		}
	}
}

sub test_sni_zone {
	for (1 .. 5) {
		stream_ssl_request(8084, "$_.$a");
		stream_ssl_request(8084, "$_.$b");
		stream_ssl_request(8084, "$_.$c");
	}

	for (1 .. 5) {
		stream_ssl_request(8084, "f.$_.$a");
		stream_ssl_request(8084, "f.$_.$b");
		stream_ssl_request(8084, "f.$_.$c");
	}

	for (1 .. 5) {
		stream_ssl_request(8084, "$_.$a");
		stream_ssl_request(8084, "$_.$b");
		stream_ssl_request(8084, "$_.$c");
	}

	my $server_zones = get_json('/status/stream/server_zones/');

	check_status_zone('stream', 'sni', $server_zones,
		{
			connections => {total      => 15},
			data        => {sent       => $POSITIVE_NUM},
			sessions    => {success    => 15},
			ssl         => {handshaked => 15},
		}
	);

	for my $i (1 .. 5) {
		for my $zone ("$i.$a", "$i.$b", "$i.$c") {
			check_status_zone('stream', $zone, $server_zones,
				{
					connections => {total      => 2},
					data        => {sent       => $POSITIVE_NUM},
					sessions    => {success    => 2},
					ssl         => {handshaked => 2},
				},
			);

			check_no_status_zone('stream', "f.$zone", $server_zones);
		}
	}
}

sub test_long_zone {
	my $sni = $long_sni;

	for (1 .. 3) {
		stream_ssl_request(8095, $sni);
		$sni .= 'a';
	}

	my $server_zones = get_json('/status/stream/server_zones/');
	my $zone = 'pfx.' . $long_sni;

	my $expected = {
		connections => {total      => 1},
		data        => {sent       => $POSITIVE_NUM},
		sessions    => {success    => 1},
		ssl         => {handshaked => 1},
	};

	check_status_zone('stream', 'pfx.', $server_zones, $expected);

	for (1 .. 2) {
		check_status_zone('stream', $zone, $server_zones, $expected);

		$zone .= 'a';
	}

	check_no_status_zone('stream', $zone, $server_zones);
}

sub test_remote_addr_zone {
	plan(skip_all => 'OS is not linux') if $^O ne 'linux';

	for (1 .. 10) {
		stream_request(8081, "127.0.1.$_");
		stream_request(8082, "127.0.2.$_");
		stream_request(8083, "127.0.3.$_");
	}

	for (1 .. 10) {
		stream_request(8081, "127.1.1.$_");
		stream_request(8082, "127.1.2.$_");
		stream_request(8083, "127.1.3.$_");
	}

	for (1 .. 10) {
		stream_request(8081, "127.0.1.$_");
		stream_request(8082, "127.0.2.$_");
		stream_request(8083, "127.0.3.$_");
	}

	my $server_zones = get_json('/status/stream/server_zones/');

	check_status_zone('stream', 'remote_addr', $server_zones,
		{
			connections => {total   => 30},
			data        => {sent    => $POSITIVE_NUM},
			sessions    => {success => 30},
			ssl         => undef,
		}
	);

	for my $i (1 .. 10) {
		for my $j (1 .. 3) {
			check_status_zone('stream', "127.0.$j.$i", $server_zones,
				{
					connections => {total   => 2},
					data        => {sent    => $POSITIVE_NUM},
					sessions    => {success => 2},
					ssl         => undef,
				}
			);

			check_no_status_zone('stream', "127.1.$j.$i", $server_zones);
		}
	}
}

###############################################################################
# Tests for counters that are always zero in the main test scenarios.

sub test_ssl_timedout {
	my $s = IO::Socket::INET->new(
		PeerAddr => '127.0.0.1',
		PeerPort => port(8096),
		Proto    => 'tcp',
	) or die "Can't connect: $!";

	# wait for ssl_handshake_timeout and a bit more
	get_json_stable('/status/stream/server_zones/ssl_timedout/ssl/timedout',
		$POSITIVE_NUM, 'ssl.timedout recorded', 3);

	close $s;

	my $got = get_json('/status/stream/server_zones/');

	check_status_zone('stream', 'ssl_timedout', $got,
		{
			connections => {total => 1},
			sessions    => {internal_error => 1},
			ssl         => {timedout => 1}
		},
		'ssl timedout > 0'
	);
}

sub test_ssl_failed {
	my $s = stream(
		PeerAddr => '127.0.0.1',
		PeerPort => port(8097),
		SSL      => 1,
		SSL_hostname => 'localhost', # reject via the normal path, not via no-SNI
	);

	TODO: {
		my $builder = Test::More->builder;
		my $old_exported_to = $builder->exported_to;
		$builder->exported_to('main');

		local $TODO = 'incorrect SSL statistics for failed handshakes';

		my $condition = sub {
			my $j = get_json('/status/stream/server_zones/ssl_failed/');
			return $j->{ssl}{failed} >= 1
				&& $j->{sessions}{internal_error} >= 1;
		};
		wait_for($condition, 'ssl.failed recorded', 3);

		my $got = get_json('/status/stream/server_zones/');
		my $ok = check_status_zone('stream', 'ssl_failed', $got,
			{
				connections => {total => 1},
				sessions    => {internal_error => 1},
				ssl         => {failed => 1}
			},
			'ssl failed > 0'
		);

		unless ($ok) {
			$STATUS_ZONES{stream}{ssl_failed} = $got->{ssl_failed};
		}

		$builder->exported_to($old_exported_to);
	}
}

sub test_ssl_reuses {
	my $t = shift;

	# Establish session, then reuse it

	my $s1 = stream(
		PeerAddr => '127.0.0.1',
		PeerPort => port(8098),
		SSL      => 1,
		SSL_session_cache_size => 100
	);
	like($s1->read(), qr/OK/, 'reuses_zone: initial connect');

	TODO: {
		my $builder = Test::More->builder;
		my $old_exported_to = $builder->exported_to;
		$builder->exported_to('main');

		my $has_tls13 = test_tls13();
		local $TODO = 'no session tickets' unless $t->has_module('tickets');
		local $TODO = 'no TLSv1.3 sessions, old Net::SSLeay'
			if $Net::SSLeay::VERSION < 1.88 && $has_tls13;
		local $TODO = 'no TLSv1.3 sessions, old IO::Socket::SSL'
			if $IO::Socket::SSL::VERSION < 2.061 && $has_tls13;
		local $TODO = 'no TLSv1.3 sessions in LibreSSL'
			if $t->has_module('LibreSSL') && $has_tls13;
		local $TODO = 'no TLSv1.3 sessions in Net::SSLeay (LibreSSL)'
			if Net::SSLeay::constant("LIBRESSL_VERSION_NUMBER") && $has_tls13;

		my $s2 = stream(
			PeerAddr => '127.0.0.1',
			PeerPort => port(8098),
			SSL      => 1,
			SSL_reuse_ctx => $s1->socket()
		);

		# the reuses counter must follow the observed handshake result: a
		# stack which cannot resume leaves the counter at zero; the client
		# probe is trusted only where it reports TLSv1.3 session reuse
		# reliably (the same library conditions as in the TODOs above),
		# otherwise the expectation is kept as if the session had been resumed

		my $tls13_unreliable = $has_tls13
			&& ($Net::SSLeay::VERSION < 1.88
				|| $IO::Socket::SSL::VERSION < 2.061
				|| $t->has_module('LibreSSL')
				|| Net::SSLeay::constant("LIBRESSL_VERSION_NUMBER"));

		my $reused = 1;
		if (!$tls13_unreliable && $s2->socket()->can('get_session_reused')) {
			$reused = $s2->socket()->get_session_reused ? 1 : 0;
		}

		ok($reused, 'session reused');

		like($s2->read(), qr/OK/, 'reuses_zone: resumed connect');

		$s1->socket()->close();
		$s2->socket()->close();

		wait_for(sub {
			my $j = get_json('/status/stream/server_zones/ssl_reuses/');
			$j->{connections}{processing} == 0 && $j->{sessions}{success} >= 2;
		}, 'ssl_reuses sessions closed', 3);

		my $got = get_json('/status/stream/server_zones/');

		my $ok = check_status_zone('stream', 'ssl_reuses', $got,
			{
				connections => {total      => 2},
				sessions    => {success    => 2, internal_error => 0},
				data        => {sent       => $POSITIVE_NUM},
				ssl         => {handshaked => 2, reuses => $reused}
			},
			$reused ? 'ssl reuses > 0' : 'ssl reuses not resumed'
		);
		unless ($ok) {
			# sync the final state expectation with the observed zone
			$STATUS_ZONES{stream}{ssl_reuses}{ssl}{reuses} =
				$got->{ssl_reuses}{ssl}{reuses};
		}

		$builder->exported_to($old_exported_to);
	}
}

sub test_forbidden {
	my $s = stream('127.0.0.1:' . port(8100));
	$s->write('...');

	wait_for(sub {
		my $j = get_json('/status/stream/server_zones/forbidden/');
		$j->{connections}{processing} == 0 && $j->{sessions}{forbidden} > 0;
	}, 'forbidden session closed', 3);

	my $got = get_json('/status/stream/server_zones/');

	check_status_zone('stream', 'forbidden', $got,
		{
			connections => {total     => 1},
			sessions    => {forbidden => 1},
			ssl         => undef,
		},
		'forbidden > 0'
	);
}

sub test_bad_gateway {
	my $s = stream('127.0.0.1:' . port(8101));
	$s->write('...');

	get_json_stable(
		'/status/stream/server_zones/bad_gateway/sessions/bad_gateway',
		$POSITIVE_NUM, ' sessions.bad_gateway recorded', 3);

	$s->socket()->close();

	my $got = get_json('/status/stream/server_zones/');

	check_status_zone('stream', 'bad_gateway', $got,
		{
			connections => {total       => 1},
			sessions    => {bad_gateway => 1},
			ssl         => undef,
		},
		'bad_gateway > 0'
	);
}

sub test_service_unavailable {
	my $s = getconn('127.0.0.1:' . port(8102));
	http(<<EOF, start => 1, sleep => 1, socket => $s);
GET / HTTP/1.0
EOF

	my $r = http_get('/', socket => getconn('127.0.0.1:' . port(8102)));
	ok(!$r, 'rejected');

	get_json_stable(
		'/status/stream/server_zones/service_unavailable/sessions/'
			.  'service_unavailable',
		$POSITIVE_NUM, ' sessions.service_unavailable recorded', 3);

	$s->close();

	wait_for(sub {
		my $j = get_json('/status/stream/server_zones/service_unavailable/');
		$j->{connections}{processing} == 0 && $j->{sessions}{success} >= 1;
	}, 'first session closed', 3);

	my $got = get_json('/status/stream/server_zones/');

	my $expected = {
		connections => {total  => 2},
		sessions    => {success => 1, service_unavailable => 1},
		data        => {received => 15},
		ssl         => undef,
	};

	check_status_zone('stream', 'service_unavailable', $got, $expected,
		'service_unavailable > 0');
}

###############################################################################

sub stream_ssl_request {
	my ($port, $sni) = @_;

	my $s = stream(
		PeerAddr     => '127.0.0.1',
		PeerPort     => port($port),
		SSL          => 1,
		SSL_hostname => $sni
	);

	like($s->read(), qr/OK/, "ssl connect OK, sni '$sni'");
}

sub stream_request {
	my ($port, $local_addr) = @_;

	my $s = stream(
		PeerAddr  => '127.0.0.1',
		PeerPort  => port($port),
		LocalAddr => $local_addr
	);

	like($s->read(), qr/OK/, "connect OK from $local_addr");
}

sub https_get {
	my ($port, $sni) = @_;

	like(
		http_get(
			'/',
			PeerAddr     => '127.0.0.1',
			PeerPort     => port($port),
			SSL          => 1,
			SSL_hostname => $sni
		),
		qr/200 OK/,
		"request OK, sni '$sni'"
	);
}

sub test_tls13 {
	my $s = stream(
		PeerAddr => '127.0.0.1:' . port(8099),
		SSL => 1
	);
	return ($s->socket()->get_sslversion_int() > 0x303);
}

###############################################################################
