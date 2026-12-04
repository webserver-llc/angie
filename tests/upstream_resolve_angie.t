#!/usr/bin/perl

# (C) 2023 Web Server LLC

# Tests for upstream re-resolve.

###############################################################################

use warnings;
use strict;

use Test::Most;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/http_start port http_get/;
use Test::Utils qw/get_json wait_for/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

# the test depends on availability of 127.0.0.0/8 subnet on targets
plan(skip_all => '127.0.0.6 local address required')
       unless defined IO::Socket::INET->new( LocalAddr => '127.0.0.6' );

my $t = Test::Nginx->new()
	->has(qw/http http_api proxy upstream_zone reload rewrite/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;
# to (possibly) improve coverage a bit
worker_processes 4;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        zone z 1m;
        server foo.example.com:%%PORT_8081%% resolve;
        server bar.example.com:%%PORT_8082%% resolve;
        server backup.example.com:%%PORT_8081%% resolve backup;
        server nonexist.example.com:%%PORT_8081%% resolve backup;

        resolver 127.0.0.1:15353 valid=1s ipv6=off;
    }

    upstream u2 {
        zone z 1m;
        server baz.example.com:%%PORT_8081%% resolve;

        resolver 127.0.0.1:15353 valid=1s ipv6=off;
        resolver_timeout 1s;
    }

    # verify tries - multiple servers
    upstream u3 {
        zone z 1m;

        server multi.example.com:%%PORT_8081%% resolve;

        resolver 127.0.0.1:15353 valid=1s ipv6=off;
        resolver_timeout 1s;
    }

    # verify tries - regular servers
    upstream u4 {
        zone z 1m;

        server bar.example.com:%%PORT_8081%% resolve;
        server qux.example.com:%%PORT_8081%% resolve;

        resolver 127.0.0.1:15353 valid=1s ipv6=off;
        resolver_timeout 1s;
    }

    server {
        listen       127.0.0.2:%%PORT_8081%%;

        location / {
            return 404;
        }
    }

    server {
        listen       127.0.0.6:%%PORT_8081%%;

        location / {
            return 200 "goodreply";
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        location / {
            proxy_pass http://u;
        }

        location /u2 {
            proxy_pass http://u2/;
        }

        location /u3 {
            add_header  "X-Upstream-Status" "US=$upstream_status";
            proxy_next_upstream http_404;
            proxy_pass http://u3/;
        }

        location /u4 {
            add_header  "X-Upstream-Status" "US=$upstream_status";
            proxy_next_upstream http_404;
            proxy_pass http://u4/;
        }

        location /status/ {
            api /status/http/;
        }
    }

    # backends
    server {
        error_log backend1.log debug;
        listen 127.0.0.1:%%PORT_8081%%;
        listen 127.0.0.5:%%PORT_8081%%;
        location / { return 200 "B1"; }
        location /slow {
            # 1 byte/sec keeps the request alive for minutes, well past
            # the re-resolve tests below; the reply is never read to the
            # end, the request is terminated by closing the client socket
            limit_rate 1;
            return 200 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        }
    }
    server {
        error_log backend2.log debug;
        listen 127.0.0.1:%%PORT_8082%%;
        location / { return 200 "B2"; }
    }
}

EOF

# TODO: use substituted ports for parallel execution for DNS server
my %addrs = (
    'foo.example.com'    => ['127.0.0.1', '::1'],
    'bar.example.com'    => ['127.0.0.2', '::1'],
    'backup.example.com' => ['127.0.0.3', '127.0.0.4', '::1'],
    'baz.example.com'    => ['127.0.0.5', '::1'],
    'qux.example.com'    => ['127.0.0.6'],
    'multi.example.com'  => ['127.0.0.2', '127.0.0.6']
);

$t->start_resolver(15353, \%addrs);

$t->run()->plan(6);

###############################################################################

my ($port1, $port2) = (port(8081), port(8082));

my @nxaddrs = ('backup.example.com');

subtest 'initial resolve' => sub {
	# wait for nginx resolver to complete query
	# expect that upstream contains addresses from 'test_hosts' file
	wait_for(sub {
		return 0 unless http_get('/') =~ qr/200 OK/;

		my $j = get_json('/status/upstreams/u/peers/');
		($j->{"127.0.0.1:$port1"}{server} // '') eq "foo.example.com:$port1"
			&& ($j->{"127.0.0.2:$port2"}{server} // '')
				eq "bar.example.com:$port2"
			&& ($j->{"127.0.0.3:$port1"}{server} // '')
				eq "backup.example.com:$port1"
			&& ($j->{"127.0.0.4:$port1"}{server} // '')
				eq "backup.example.com:$port1";
	}, 'initial peers resolve');

	my $j = get_json('/status/upstreams/u/peers/');

	is($j->{"127.0.0.1:$port1"}{server}, "foo.example.com:$port1",
		'foo.example.com is resolved');

	is($j->{"127.0.0.2:$port2"}{server}, "bar.example.com:$port2",
		'bar.example.com resolved');

	is($j->{"127.0.0.3:$port1"}{server}, "backup.example.com:$port1",
		'backup.example.com addr 1 resolved');

	is($j->{"127.0.0.4:$port1"}{server}, "backup.example.com:$port1",
		'backup.example.com addr 2 resolved');
};

subtest 'tries - multiple and regular servers' => sub {
	# u3: multi.example.com:8081
	#       127.0.0.2	404
	#       127.0.0.6	200
	my $upstream_status_re = qr/X-Upstream-Status: US=([^\n\r]+)/;
	my ($upstream_status_1) = http_get('/u3') =~ $upstream_status_re;
	my ($upstream_status_2) = http_get('/u3') =~ $upstream_status_re;

	# the order is not significant
	cmp_bag(
		[$upstream_status_1, $upstream_status_2], ['404, 200', '200'],
		'multiple - request 1 and 2'
	);

	# u4: bar.example.com:8081
	#       127.0.0.2	404
	#     qux.example.com:8081
	#       127.0.0.6	200
	($upstream_status_1) = http_get('/u4') =~ $upstream_status_re;
	($upstream_status_2) = http_get('/u4') =~ $upstream_status_re;

	# the order is not significant
	cmp_bag(
		[$upstream_status_1, $upstream_status_2], ['404, 200', '200'],
		'regular - request 1 and 2'
	);
};

subtest 'reload with cached addresses' => sub {
	# perform reload to trigger the codepath for pre-resolve
	ok($t->reload(), 'reloaded');

	# no need to wait for resolver, we expect cached result

	my $j = get_json('/status/upstreams/u/peers/');

	is($j->{"127.0.0.1:$port1"}{server}, "foo.example.com:$port1",
		'foo.example.com is found after reload');

	is($j->{"127.0.0.2:$port2"}{server}, "bar.example.com:$port2",
		'bar.example.com is found after reload');
};

subtest 'reload without resolver' => sub {
	# now stop DNS daemon to prevent resolving, reload nginx
	# and verify upstreams are still accessible

	$t->stop_resolver();
	ok($t->reload(), 'reloaded');

	my $j = get_json('/status/upstreams/u/peers/');

	is($j->{"127.0.0.1:$port1"}{server}, "foo.example.com:$port1",
		'foo.example.com is saved');

	is($j->{"127.0.0.2:$port2"}{server}, "bar.example.com:$port2",
		'bar.example.com is saved');
};

subtest 're-resolve changed addresses' => sub {
	# start DNS server with new config, addresses changed
	%addrs = (
		'foo.example.com' => ['127.0.0.3', '::1'],
		'bar.example.com' => ['127.0.0.4', '::1'],
		'baz.example.com' => ['127.0.0.5', '::1']
	);

	$t->start_resolver(15353, \%addrs, {nxaddrs => \@nxaddrs});

	# reload nginx to force resolve
	ok($t->reload(), 'reloaded');

	# wait for re-resolve of the changed names (valid=1s)
	wait_for(sub {
		my $j = get_json('/status/upstreams/u/peers/');
		($j->{"127.0.0.3:$port1"}{server} // '') eq "foo.example.com:$port1"
			&& ($j->{"127.0.0.4:$port2"}{server} // '')
				eq "bar.example.com:$port2";
	}, 'peers re-resolved with new addresses');

	# expect 127.0.0.3 is now foo instead of 'backup'
	my $j = get_json('/status/upstreams/u/peers/');

	is($j->{"127.0.0.3:$port1"}{server}, "foo.example.com:$port1",
		'foo.example.com is new');

	is($j->{"127.0.0.4:$port2"}{server}, "bar.example.com:$port2",
		'bar.example.com is new');
};

# trigger zombie paths and test for debug refcount
subtest 'zombie peers and refcount' => sub {
	plan(skip_all => 'requires debug')
		unless $t->has_module('debug');

	is(get_json("/status/upstreams/u2/peers/127.0.0.5:$port1/server"),
		"baz.example.com:$port1", 'baz in u2 is ok');

	# start 2 long requests  (backend is baz.example.com)

	my $s = IO::Socket::INET->new(
		Proto    => 'tcp',
		PeerAddr => '127.0.0.1',
		PeerPort => port(8080)
	)
		or die "cannot create socket: $!\n";

	http_start(<<EOF, socket => $s);
GET /u2/slow HTTP/1.0
Host: localhost

EOF

	my $s2 = IO::Socket::INET->new(
		Proto    => 'tcp',
		PeerAddr => '127.0.0.1',
		PeerPort => port(8080)
	)
		or die "cannot create socket: $!\n";

	http_start(<<EOF, socket => $s2);
GET /u2/slow HTTP/1.0
Host: localhost

EOF

	# wait for angie to connect to backends
	wait_for(sub {
		my $p = get_json("/status/upstreams/u2/peers/127.0.0.5:$port1");
		($p->{refs} // 0) == 2;
	}, '2 long requests to backend started');

	# now delete corresponding DNS records:
	#	- stop the DNS server
	#	- restart it with new config without baz.example.com

	$t->stop_resolver();

	# start DNS server with new config, addresses changed
	%addrs = (
		'foo.example.com' => ['127.0.0.3', '::1'],
		'bar.example.com' => ['127.0.0.4', '::1'],
	);
	my @nxservers = ('example.com');

	$t->start_resolver(15353, \%addrs, {nxaddrs => \@nxaddrs,
		nxservers => \@nxservers});

	# wait for resolve timer to occur (resolver_timeout is 1s for u2)
	wait_for(sub {
		my $z = get_json('/status/upstreams/u2/zombies');
		defined $z && !ref $z && $z == 1;
	}, 'zombie appeared after name resolver dropped used peer');

	# close the connections to drop the references: the throttled reply never
	# completes, so there is nothing to read and http_end() would just time out
	# without closing the socket

	$s->close;
	$s2->close;

	wait_for(sub {
		my $p = get_json("/status/upstreams/u2/peers/127.0.0.5:$port1");
		($p->{error} // '') eq 'PathNotFound';
	}, 'peer destroyed after last reference dropped');
};

###############################################################################
