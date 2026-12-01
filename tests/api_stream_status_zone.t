#!/usr/bin/perl

# (C) 2024 Web Server LLC

# Tests for stream 'status_zone' directive.

###############################################################################

use warnings;
use strict;

use Test::Deep qw/cmp_deeply/;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::API qw/%STATUS_ZONES fill_status_zone check_status_zone
	check_no_status_zone/;
use Test::Nginx;
use Test::Nginx::Stream qw/stream/;
use Test::Utils qw/get_json :re/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http_api stream stream_ssl_preread/)
	->has(qw/stream_ssl stream_return stream_map socket_ssl_sni stream_pass/)
	->has(qw/rewrite sni/)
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
		for (qw(sni sni_pass server_cert_type long));

	fill_status_zone('stream', $_, {ssl => undef})
		for (qw(sni_preread remote_addr));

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

###############################################################################
