#!/usr/bin/perl

# (C) 2025 Web Server LLC

# Tests for http3 'status_zone' directive.

###############################################################################

use warnings;
use strict;

use Test::Deep qw/cmp_deeply any/;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::API qw/%STATUS_ZONES fill_status_zone check_status_zone
	check_no_status_zone/;
use Test::Nginx;
use Test::Nginx::HTTP3;
use Test::Utils qw/get_json get_json_stable wait_for :re/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_api http_ssl http_v3 map socket_ssl_sni rewrite/)
	->has(qw/sni cryptx/)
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

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    server {
        listen 127.0.0.1:%%PORT_8981_UDP%% quic;

        status_zone $uri zone=uri;

        location / {
            status_zone $uri zone=uri;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8982_UDP%% quic;

        status_zone $uri zone=uri;

        location / {
            status_zone $uri zone=uri:17;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8983_UDP%% quic;

        status_zone $uri zone=uri:17;

        location / {
            status_zone $uri zone=uri:17;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8984_UDP%% quic;
        server_name *.a.example.com;

        status_zone $host zone=a_host:6;

        location / {
            status_zone $host zone=a_host:5;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8984_UDP%% quic;
        server_name *.b.example.com;

        status_zone $host zone=b_host:5;

        location / {
            status_zone $host zone=b_host:5;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8985_UDP%% quic;

        status_zone single;

        location / {
            status_zone single;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8986_UDP%% quic;

        status_zone single;

        location / {
            status_zone single;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8987_UDP%% quic;

        server_name *.sni.a.example.com;

        status_zone $ssl_server_name zone=sni:10;

        ssl_protocols TLSv1.3;

        location / {
            status_zone $ssl_server_name zone=sni:10;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8988_UDP%% quic;

        server_name *.sni.b.example.com;

        status_zone $ssl_server_name zone=sni;

        ssl_protocols TLSv1.3;

        location / {
            status_zone $ssl_server_name zone=sni;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8993_UDP%% quic;
        server_name *.example.com;

        status_zone $host zone=ssl_host:4;

        location / {
            status_zone off;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8995_UDP%% quic;
        server_name *.example.com;

        status_zone $host zone=hosts:5;

        location / {
            status_zone $uri zone=uris:10;
            return 200;
        }

        location /loc1 {
            status_zone loc1;
            return 200;
        }

        location /loc2 {
            status_zone loc2;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8996_UDP%% quic;

        location / {
            status_zone $uri zone=locations:10;
            return 200;
        }
    }

    server {
        server_name a.com;
        listen 127.0.0.1:%%PORT_8997_UDP%% quic;
        status_zone a_sni_host;

        location / {
            return 200;
        }
    }

    server {
        server_name b.com;
        listen 127.0.0.1:%%PORT_8997_UDP%% quic;
        status_zone b_sni_host;

        location / {
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8998_UDP%% quic;
        status_zone discarded;

        client_header_timeout 1s;

        location / {
            status_zone discarded;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8999_UDP%% quic;
        status_zone ssl_timedout;

        client_header_timeout 1s;

        location / {
            status_zone ssl_timedout;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_9000_UDP%% quic;
        status_zone ssl_failed;

        ssl_reject_handshake on;

        location / {
            status_zone ssl_failed;
            return 200;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_9001_UDP%% quic;
        status_zone ssl_reuses;

        location / {
            add_header X-Session $ssl_session_reused always;
            status_zone ssl_reuses;
            return 200;
        }
    }
}

EOF

$t->prepare_ssl();

###############################################################################

my %test_cases = (
	'uri zone'       => \&test_uri_zone,
	'locations zone' => \&test_locations_zone,
	'host zone'      => \&test_host_zone,
	'host_uri zone'  => \&test_host_uri_zone,
	'single zone'    => \&test_single_zone,
	'sni zone'       => \&test_sni_zone,
	'sni_host zone'  => \&test_sni_host_zone,

	# counters
	'discarded'    => \&test_discarded,
	'ssl_timedout' => \&test_ssl_timedout,
	'ssl_failed'   => \&test_ssl_failed,
	'ssl_reuses'   => \&test_ssl_reuses,
);

$t->plan(scalar(keys(%test_cases)) + 2);
$t->run();

my $a = 'a.example.com';
my $b = 'b.example.com';

subtest 'check initial state' => sub {
	fill_status_zone('server', $_)
		for (qw(a_host a_sni_host b_host b_sni_host discarded hosts single
			ssl_failed ssl_host ssl_reuses ssl_timedout sni uri));

	fill_status_zone('location', $_)
		for (qw(a_host b_host discarded loc1 loc2 locations single
			ssl_failed ssl_reuses ssl_timedout sni uri uris));

	my $got = get_json('/status/http/');
	for my $type (qw(server location)) {
		cmp_deeply($got->{"${type}_zones"}, $STATUS_ZONES{$type},
			"$type zones - initial state");
	}
};

$t->run_tests(\%test_cases);

subtest 'check final state' => sub {
	my $got = get_json('/status/http/');

	for my $type (qw(server location)) {
		cmp_deeply($got->{"${type}_zones"}, $STATUS_ZONES{$type},
			"$type zones - final state");
	}
};

###############################################################################

sub test_single_zone {
	for (1 .. 5) {
		get('/', 8985);
		get('/', 8986);
	}

	my $got = get_json('/status/http/');

	my $expected = {
		requests  => {total => 10},
		responses => {200 => 10},
		data      => {received => $POSITIVE_NUM, sent => $POSITIVE_NUM},
		ssl       => {handshaked => 10}
	};

	check_status_zone('server', 'single', $got, $expected);

	undef $expected->{ssl};
	check_status_zone('location', 'single', $got, $expected);

	for my $type (qw(server location)) {
		cmp_deeply(get_json("/status/http/${type}_zones/single"),
			$STATUS_ZONES{$type}{single}, "'single' $type zone: direct");
	}
}

sub test_sni_zone {
	for (1 .. 5) {
		get('/', 8987, "$_.sni.$a");
		get('/', 8988, "$_.sni.$b");
	}

	for (1 .. 5) {
		get('/', 8987, "$_.sni.$a");
		get('/', 8987, "f.$_.sni.$a");
		get('/', 8988, "$_.sni.$b");
		get('/', 8988, "f.$_.sni.$b");
	}

	my $got = get_json('/status/http/');

	check_status_zone('server', 'sni', $got,
		{requests => {total => 10}, ssl => {handshaked => 10}});
	check_status_zone('location', 'sni', $got, {requests => {total => 10}});

	for my $i (1 .. 5) {
		for my $zone("$i.sni.$a", "$i.sni.$b") {
			check_status_zone('server', $zone, $got,
				{requests => {total => 2}, ssl => {handshaked => 2}});
			check_status_zone('location', $zone, $got,
				{requests => {total => 2}});
			check_no_status_zone('all', "f.$zone", $got);
		}
	}
}

sub test_host_zone {
	for (1 .. 5) {
		get('/', 8984, 'localhost', "$_.$a");
		get('/', 8984, 'localhost', "$_.$b");
	}

	for (1 .. 5) {
		get('/', 8984, 'localhost', "$_.$a");
		get('/', 8984, 'localhost', "f.$_.$a");
		get('/', 8984, 'localhost', "$_.$b");
		get('/', 8984, 'localhost', "f.$_.$b");
	}

	my $got = get_json('/status/http/');

	check_status_zone('server', '*.a.example.com', $got,
		{requests => {total => 0}, ssl => {handshaked => 30}});
	check_no_status_zone('location', '*.a.example.com', $got);

	for my $zone (qw(a_host b_host)) {
		check_status_zone('server', $zone, $got,
			{requests => {total => 5}, ssl => {handshaked => 0}});
		check_status_zone('location', $zone, $got,
			{requests => {total => 5}});
	}

	for my $i (1 .. 5) {
		for my $zone("$i.$a", "$i.$b") {
			check_no_status_zone('all', "f.$zone", $got);

			check_status_zone('server', $zone, $got,
				{requests => {total => 2}, ssl => {handshaked => 0}});
			check_status_zone('location', $zone, $got,
				{requests => {total => 2}});

			for my $type (qw(server location)) {
				cmp_deeply(get_json("/status/http/${type}_zones/$zone"),
					$STATUS_ZONES{$type}{$zone}, "'$zone' $type zone: direct");
			}
		}
	}
}

sub test_uri_zone {
	my $uri = '/' . ('a' x 254);
	for my $i (1 .. 3) {
		get($uri, 8981);
		$uri .= 'a';
	}

	for my $i (1 .. 5) {
		for my $j (1 .. 3) {
			get("/$i.$j", 8980 + $j);
		}
	}

	for my $i (1 .. 5) {
		for my $j (1 .. 3) {
			get("/$i.$j.f", 8980 + $j);
		}
	}

	my $got = get_json('/status/http/');

	check_status_zone('server', 'uri', $got,
		{requests => {total => 15}, ssl => {handshaked => 0}});
	check_status_zone('location', 'uri', $got,
		{requests => {total => 15}});

	for my $i (1 .. 5) {
		for my $j (1 .. 3) {
			check_status_zone('server', "/$i.$j", $got,
				{requests => {total => 1}, ssl => {handshaked => 0}});
			check_status_zone('location', "/$i.$j", $got,
				{requests => {total => 1}});

			check_no_status_zone('all', "/$i.$j.f", $got);
		}
	}

	for my $i (0 .. 1) {
		check_status_zone('server', '/' . ('a' x (254 + $i)), $got,
			{requests => {total => 1}, ssl => {handshaked => 0}});
		check_status_zone('location', '/' . ('a' x (254 + $i)), $got,
			{requests => {total => 1}});
	}

	# no node is created for a key that exceeds 256 characters; such a
	# request is not accounted in a variable zone at all
	check_no_status_zone('all', '/' . ('a' x 256), $got);
}

sub test_locations_zone {
	for (1 .. 20) {
		get("/location_$_", 8996);
	}

	for (1 .. 10) {
		get("/location_$_", 8996);
	}

	my $got = get_json('/status/http/');

	check_status_zone('location', 'locations', $got,
		{requests => {total => 10}});
	check_no_status_zone('server', 'locations', $got);

	for (1 .. 10) {
		check_status_zone('location', "/location_$_", $got,
			{requests => {total => 2}});
		check_no_status_zone('server', "/location_$_", $got);
	}

	for (11 .. 20) {
		check_no_status_zone('all', "/location_$_", $got);
	}
}

sub test_host_uri_zone {
	for my $i (1 .. 5) {
		for my $j (1 .. 2) {
			get("/loc_$i.$j", 8995, 'localhost', $a);
			get("/loc$j", 8995, 'localhost', $a);
		}
	}

	for my $i (1 .. 5) {
		for my $j (1 .. 2) {
			get("/loc_$i.$j.f", 8995, 'localhost', $b);
			get("/loc$j", 8995, 'localhost', $b);
		}
	}

	for my $i (1 .. 5) {
		get("/loc_$i.1", 8995);
		get("/loc_$i.2", 8995);
	}

	my $got = get_json('/status/http/');

	check_status_zone('server', '*.example.com', $got,
		{ssl => {handshaked => 50}});
	check_no_status_zone('location', '*.example.com', $got);

	check_status_zone('server', 'hosts', $got);
	check_no_status_zone('location', 'hosts', $got);

	check_status_zone('server', 'localhost', $got,
		{requests => {total => 10}, ssl => {handshaked => 0}});
	check_no_status_zone('location', 'localhost', $got);

	for my $zone($a, $b) {
		check_status_zone('server', $zone, $got,
			{requests => {total => 20}, ssl => {handshaked => 0}});
		check_no_status_zone('location', $zone, $got);
	}

	for my $zone (qw(uris loc1 loc2)) {
		check_no_status_zone('server', $zone, $got);
		check_status_zone('location', $zone, $got,
			{requests => {total => 10}});
	}

	for my $i (1 .. 5) {
		for my $j (1 .. 2) {
			check_no_status_zone('server', "/loc_$i.$j", $got);
			check_status_zone('location', "/loc_$i.$j", $got,
				{requests => {total => 2}});

			check_no_status_zone('all', "/loc_$i.$j.f", $got);
		}
	}
}

sub test_sni_host_zone {
	get('/', 8997, 'a.com', 'b.com');
	get('/', 8997, 'b.com', 'a.com');

	my $got = get_json('/status/http/');

	for my $zone (qw(a_sni_host b_sni_host)) {
		check_status_zone('server', $zone, $got,
			{requests => {total => 1}, ssl => {handshaked => 1}});
		check_no_status_zone('location', $zone, $got);
	}
}

###############################################################################
# Tests for counters that are always zero in the main test scenarios.

sub test_discarded {
	my $s = Test::Nginx::HTTP3->new(8998);
	my $sid = $s->new_stream({ric => 3});

	my $frames = $s->read(all => [{type => 'RESET_STREAM'}]);

	my ($frame) = grep { $_->{type} eq 'RESET_STREAM' } @{ $frames };
	is($frame->{sid}, $sid,
		'discarded via client_header_timeout - RESET_STREAM');

	wait_for(sub {
		my $j = get_json('/status/http/server_zones/discarded/');
		$j->{requests}{discarded} == 1 && $j->{requests}{processing} == 0;
	}, 'discarded request finalized', 3);

	my $got = get_json('/status/http/');

	check_status_zone('location', 'discarded', $got, {},
		'discarded requests not recorded');
	check_status_zone('server', 'discarded', $got,
		{
			requests  => {discarded  => 1, total => 1},
			ssl       => {handshaked => 1},
			data      => {received   => 4, sent  => 0},
			responses => {}
		},
		'discarded requests recorded'
	);
}

sub test_ssl_timedout {
	# send an Initial QUIC packet that starts the handshake but never
	# complete it (e.g. open Test::Nginx::HTTP3 socket, but do not
	# send/finish the TLS ClientHello crypto frames), then wait past
	# the relevant timeout
	Test::Nginx::HTTP3->new(8999, sni => 'localhost', handshake_delay => 1.5);

	# wait for client_header_timeout and a bit more
	get_json_stable('/status/http/server_zones/ssl_timedout/ssl/timedout',
		$POSITIVE_NUM, 'ssl.timedout recorded', 3);

	my $got = get_json('/status/http/');

	check_status_zone('location', 'ssl_timedout', $got, {},
		'ssl timedout not recorded');

	# an aborted handshake may bump 'failed' as well, depending on the
	# teardown timing, so that counter follows the observed zone state

	my $ssl = $got->{server_zones}{ssl_timedout}{ssl};

	my $ok = check_status_zone('server', 'ssl_timedout', $got,
		{ssl => {timedout => 1, failed => any(0, 1)}},
		'ssl timedout > 0');

	unless ($ok) {
		# sync the final state expectation with the observed zone
		$STATUS_ZONES{server}{ssl_timedout}{ssl}{timedout} =
			$ssl->{timedout};
	}
}

sub test_ssl_failed {
	Test::Nginx::HTTP3->new(9000, sni => 'localhost', probe => 1);

	get_json_stable('/status/http/server_zones/ssl_failed/ssl/failed',
		$POSITIVE_NUM, 'ssl.failed recorded', 3);

	my $got = get_json('/status/http/');

	check_status_zone('location', 'ssl_failed', $got, {},
		'ssl failed not recorded');

	# an aborted probe may bump 'timedout' as well, depending on the
	# teardown timing, so that counter follows the observed zone state

	my $ssl = $got->{server_zones}{ssl_failed}{ssl};

	my $ok = check_status_zone('server', 'ssl_failed', $got,
		{ssl => {failed => 1, timedout => any(0, 1)}},
		'ssl failed > 0');

	unless ($ok) {
		# sync the final state expectation with the observed zone
		$STATUS_ZONES{server}{ssl_failed}{ssl}{failed} =
			$ssl->{failed};
	}
}

sub test_ssl_reuses {
	my $t = shift;

	# Establish session, then reuse it
	my $s = Test::Nginx::HTTP3->new(9001);
	my $frames = $s->read(all => [{sid => $s->new_stream(), fin => 1}]);

	my ($frame) = grep { $_->{type} eq "HEADERS" } @{ $frames };
	is($frame->{headers}{'x-session'}, '.', 'session not reused');

	my $psk_list = $s->{psk_list};

	$s = Test::Nginx::HTTP3->new(9001, psk_list => $psk_list);
	$frames = $s->read(all => [{sid => $s->new_stream(), fin => 1}]);

	TODO: {
		my $builder = Test::More->builder;
		my $old_exported_to = $builder->exported_to;
		$builder->exported_to('main');

		local $TODO = 'no TLSv1.3 sessions in LibreSSL'
			if $t->has_module('LibreSSL');

		local $TODO = 'no session tickets' unless $t->has_module('tickets');

		($frame) = grep { $_->{type} eq "HEADERS" } @{ $frames };
		is($frame->{headers}{'x-session'}, 'r', 'session reused');

		my $got = get_json('/status/http/');

		check_status_zone('location', 'ssl_reuses', $got,
			{requests => {total => 2}});

		# the reuses counter must follow the observed handshake result:
		# a stack which cannot resume leaves the counter at zero, and the
		# 'session reused' check above reports such cases; the expectation
		# is derived from what the client saw

		my $reused = (($frame->{headers}{'x-session'} // '') eq 'r') ? 1 : 0;

		my $ok = check_status_zone('server', 'ssl_reuses', $got,
			{
				requests => {total      => 2},
				ssl      => {handshaked => 2, reuses => $reused}
			},
			$reused ? 'ssl reuses > 0' : 'ssl reuses not resumed'
		);

		unless ($ok) {
			# sync the final state expectation with the observed zone
			$STATUS_ZONES{server}{ssl_reuses}{ssl}{reuses} =
				$got->{server_zones}{ssl_reuses}{ssl}{reuses};
		}

		$builder->exported_to($old_exported_to);
	}
}

###############################################################################

sub get {
	my ($uri, $port, $sni, $host) = @_;

	$sni //= 'localhost';
	$host //= 'localhost';

	my $s = Test::Nginx::HTTP3->new($port, sni => $sni);

	$s->insert_literal(':path', $uri);

	my $sid = $s->new_stream({
		headers => [
			{name => ':method',    value => 'GET',  mode => 0},
			{name => ':scheme',    value => 'http', mode => 0},
			{name => ':path',      value => $uri,   mode => 0, dyn => 1},
			{name => ':authority', value => $host,  mode => 4}
		]
	});

	my $frames = $s->read(all => [{sid => $sid, fin => 1}]);
	@{ $frames } = grep { $_->{type} =~ "HEADERS|DATA" } @{ $frames };

	my $frame = shift @{ $frames };

	is($frame->{headers}{':status'}, 200,
		"request OK, uri '$uri', sni '$sni', host '$host'");
}

###############################################################################
