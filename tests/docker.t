#!/usr/bin/perl

# (C) 2025 Web Server LLC

# Tests for updating http upstreams via Docker labels.

###############################################################################

use warnings;
use strict;

use Test::Deep qw/ deep_diag cmp_details superhashof /;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Docker;
use Test::Nginx;
use Test::Utils qw/get_json wait_until/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'unsafe, may interfere with running containers.')
	unless $ENV{TEST_ANGIE_UNSAFE};

unless (caller) {
	my $t = Test::Nginx->new()
		->has(qw/http http_api upstream_zone docker upstream_sticky proxy/)
		->has(qw/stream stream_upstream_zone stream_upstream_sticky/);

	my $docker_helper = eval {
		Test::Docker->new({
			container_engine => 'docker',
			networks => ['angie_test_network']
		 });
	};
	if ($@) {
		plan(skip_all => $@);
	}

	$t->write_file_expand('nginx.conf', prepare_config($docker_helper));

	my %test_cases = prepare_test_cases($docker_helper);

	$t->plan(scalar keys %test_cases);

	$t->run();

	$t->run_tests(\%test_cases);
}

###############################################################################

sub prepare_config {
	my $docker_helper = shift;

	return <<"EOF"
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    docker_endpoint $docker_helper->{endpoint};

    upstream u1 {
        zone http_z 1m;
    }

    upstream u2 {
        zone http_z;
    }

    server {
        listen %%PORT_8080%%;
        server_name localhost;

        location /api/ {
            api /;
        }

        location /pass1 {
            proxy_pass http://u1;
        }

        location /pass2 {
            proxy_pass http://u2;
        }

    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    upstream u1 {
        zone stream_z 1m;
    }

    upstream u2 {
        zone stream_z;
    }

    server {
        listen %%PORT_9090%%;
        server_name localhost;

        proxy_pass u1;
    }

    server {
        listen %%PORT_9091%%;
        server_name localhost;

        proxy_pass u2;
    }
}

EOF

}

sub prepare_test_cases {
	my $docker_helper = shift;

	my $container_engine = $docker_helper->{container_engine};

	eval {
		$docker_helper->start_containers(1, '');
		$docker_helper->pause_containers('pause');
		$docker_helper->pause_containers('unpause');
		$docker_helper->stop_containers();
	};
	if ($@) {
		plan(skip_all => "$container_engine pause is not supported: $@");
	}

	return (
		"3 $container_engine containers" => {
			test_sub    => \&test_containers,
			test_params => {docker_helper => $docker_helper, count => 3},
		},
		"10 $container_engine containers" => {
			test_sub    => \&test_containers,
			test_params => {docker_helper => $docker_helper, count => 10},
		},
		"1 $container_engine container" => {
			test_sub    => \&test_containers,
			test_params => {docker_helper => $docker_helper, count => 1},
		},
		"15 $container_engine containers" => {
			test_sub    => \&test_containers,
			test_params => {docker_helper => $docker_helper, count => 15},
		},
		"4 $container_engine containers" => {
			test_sub    => \&test_containers,
			test_params => {docker_helper => $docker_helper, count => 4},
		},
		"30 $container_engine containers" => {
			test_sub    => \&test_containers,
			test_params => {docker_helper => $docker_helper, count => 30},
		},
	);
}

sub test_containers {
	my ($t, $test_params) = @_;

	my $docker_helper = $test_params->{docker_helper};
	my $container_engine = $docker_helper->{container_engine};

	# containers from the previous subtest may still exist
	$docker_helper->stop_containers();

	check_no_stale_peers($t, $container_engine);

	$docker_helper->start_containers($test_params->{count}, prepare_labels());

	my @ips = $docker_helper->get_container_ips_per_network(
		'angie_test_network');

	my %expected_peers = (
		http => {
			u1 => {
				80 => {sid => 'sid1', weight => 2, backup => JSON::false()},
			},
			u2 => {
				90 => {sid => 'sid2', weight => 5, backup => JSON::true()},
			},
		},
		stream => {
			u1 => {
				81 => {sid => 'sid3', weight => 10, backup => JSON::false()},
			},
			u2 => {
				91 => {sid => 'sid4', weight => 15, backup => JSON::true()},
			},
		},
	);

	my $expected;
	while (my ($type, $upstreams) = each %expected_peers) {
		my %ups;
		while (my ($upstream_name, $upstream) = each %{ $upstreams }) {
			my %peers;
			while (my ($port, $peer) = each %{ $upstream }) {
				foreach my $ip (@ips) {
					my $peer_addr = "$ip:$port";
					$peers{$peer_addr} = superhashof({
						%{ $peer },
						server => $peer_addr,
						state  => 'up',
					});
				}
			}
			$ups{$upstream_name} = superhashof({peers => \%peers});
		}
		$expected->{$type} = superhashof({upstreams => \%ups});
	}

	if (check_peers_created($container_engine, $expected)) {

		$docker_helper->pause_containers('pause');

		check_peers($container_engine, $expected, 'down');

		$docker_helper->pause_containers('unpause');

		check_peers($container_engine, $expected, 'up');
	}

	$docker_helper->stop_containers();
}

sub prepare_labels {
	my $labels = ' -l "angie.http.upstreams.u1.port=80"'
		. ' -l "angie.http.upstreams.u1.weight=2"'
		. ' -l "angie.http.upstreams.u1.max_conns=20"'
		. ' -l "angie.http.upstreams.u1.max_fails=5"'
		. ' -l "angie.http.upstreams.u1.fail_timeout=10s"'
		. ' -l "angie.http.upstreams.u1.slow_start=10s"'
		. ' -l "angie.http.upstreams.u1.backup=false"'
		. ' -l "angie.http.upstreams.u1.sid=sid1"'

		. ' -l "angie.http.upstreams.u2.port=90"'
		. ' -l "angie.http.upstreams.u2.weight=5"'
		. ' -l "angie.http.upstreams.u2.max_conns=25"'
		. ' -l "angie.http.upstreams.u2.max_fails=10"'
		. ' -l "angie.http.upstreams.u2.fail_timeout=5s"'
		. ' -l "angie.http.upstreams.u2.slow_start=5s"'
		. ' -l "angie.http.upstreams.u2.backup=true"'
		. ' -l "angie.http.upstreams.u2.sid=sid2"'

		. ' -l "angie.stream.upstreams.u1.port=81"'
		. ' -l "angie.stream.upstreams.u1.weight=10"'
		. ' -l "angie.stream.upstreams.u1.max_conns=20"'
		. ' -l "angie.stream.upstreams.u1.max_fails=5"'
		. ' -l "angie.stream.upstreams.u1.slow_start=15s"'
		. ' -l "angie.stream.upstreams.u1.fail_timeout=15s"'
		. ' -l "angie.stream.upstreams.u1.backup=false"'
		. ' -l "angie.stream.upstreams.u1.sid=sid3"'

		. ' -l "angie.stream.upstreams.u2.port=91"'
		. ' -l "angie.stream.upstreams.u2.weight=15"'
		. ' -l "angie.stream.upstreams.u2.max_conns=25"'
		. ' -l "angie.stream.upstreams.u2.max_fails=1"'
		. ' -l "angie.stream.upstreams.u2.slow_start=3s"'
		. ' -l "angie.stream.upstreams.u2.fail_timeout=3s"'
		. ' -l "angie.stream.upstreams.u2.backup=true"'
		. ' -l "angie.stream.upstreams.u2.sid=sid4"'
		. ' -l "angie.network=angie_test_network"';

	return $labels;
}

sub check_no_stale_peers {
	my ($t, $container_engine) = @_;

	# the container engine may drop some events when many containers are
	# removed at once, and the watcher cannot recover from a lost "die"
	# event, so stale peers are left in the upstreams; they are reported
	# here to localize the failure, then Angie is restarted to get a
	# clean state before the following subtests

	my ($stale_cnt, %stale);

	wait_until {
		$stale_cnt = 0;
		undef %stale;

		my $api_status = get_json('/api/status/');
		return 0 if ref $api_status ne 'HASH';

		while (my ($type, $section) = each %{ $api_status }) {
			while (my ($uname, $u) = each %{ $section->{upstreams} // {} }) {
				$stale{$type}{$uname} = [ sort keys %{ $u->{peers} // {} } ];
				$stale_cnt += scalar @{ $stale{$type}{$uname} };
			}
		}

		return !$stale_cnt;
	} timeout => 5;

	local $TODO = $stale_cnt
		? "$container_engine container engine may drop some events"
		: undef;

	is($stale_cnt, 0,
		"no stale peers after removing $container_engine containers");

	return unless $stale_cnt;

	diag("stale peers left after removing $container_engine containers: ");
	diag explain(\%stale);

	$t->stop();
	$t->run();
}

sub check_peers_created {
	my ($container_engine, $expected) = @_;

	my ($ok, $stack, $got);

	wait_until {
		$got = get_json('/api/status/');
		($ok, $stack) = cmp_details($got, superhashof($expected));
		return $ok;
	};

	unless ($ok) {
		diag(deep_diag($stack));
		note(explain({got => $got}));
	}

	return ok($ok, "all $container_engine peers created");
}

sub check_peers {
	my ($container_engine, $expected, $state_expected) = @_;

	for my $type_exp (values %{ $expected }) {
		for my $upstream (values %{ $type_exp->{val}{upstreams} }) {
			for my $peer (values %{ $upstream->{val}{peers} }) {
				$peer->{val}{state} = $state_expected;
			}
		}
	}

	my ($ok, $stack, $got);

	wait_until {
		$got = get_json('/api/status/');
		($ok, $stack) = cmp_details($got, superhashof($expected));
		return $ok;
	};

	unless ($ok) {
		diag(deep_diag($stack));
		note(explain({got => $got}));
	}

	return ok($ok, "all $container_engine peers are $state_expected");
}

###############################################################################
