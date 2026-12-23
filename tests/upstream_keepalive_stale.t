#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for stale cached connections in upstream keepalive.
#
# A cached upstream connection may become unusable while it sits idle in the
# cache: the upstream may send a GOAWAY frame or close the connection.  The
# idle close handler evicts such a connection as soon as it is dispatched,
# but a request may look the connection up in the cache before that, since
# the request event and the stale connection event are dispatched in one
# batch, the request one first.
#
# The test forces exactly this ordering: it stops the worker process, queues
# the request bytes and the GOAWAY on their sockets, and only then resumes
# the worker.  The lookup must evict the stale connection - returning its
# cache item to the free list and decrementing the "keepalive" statistics
# counter - and proceed to a new connection, and it must never close the
# stale connection twice.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;
use Test::Control qw/angie_ps/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy upstream_keepalive/)
	->has(qw/http_api upstream_zone access/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

worker_processes 1;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        zone zu 256k;
        server 127.0.0.1:8081;

        keepalive 1;
        keepalive_timeout 1h;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /status/ {
            api /status/;

            allow 127.0.0.1;
            deny all;
        }

        location / {
            proxy_http_version        2;

            proxy_pass http://u;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon);
$t->waitforsocket('127.0.0.1:' . port(8081));

$t->try_run('no proxy_http_version 2')->plan(7);

###############################################################################

my $worker;

my $stopped = 0;

END {
	kill 'CONT', $worker if $stopped && $worker;
}

SKIP: {

# the stale ordering can only be forced by stopping the worker process

my $ps = eval { angie_ps() };

for my $w (($ps ? @{ $ps->{workers} } : ())) {
	$worker = $w->{pid}
		if $w->{ppid} == $t->get_master_pid() && $w->{state} eq 'active';
}

skip 'cannot determine worker process', 7 unless $worker;

# request 1: a new upstream connection is created and cached

my $s = IO::Socket::INET->new(
	Proto => 'tcp',
	PeerAddr => '127.0.0.1:' . port(8080)
) or die "Can't connect: $!\n";

$s->autoflush(1);

$s->syswrite("GET /stale/1 HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a");

my $r = read_response($s);

like($r, qr/200 OK/, 'request 1 is 200');
like($r, qr/SEE-THIS1/, 'request 1 served on connection 1');

# stop the worker process and make sure it is really stopped, so that
# neither the request below nor the daemon's GOAWAY can be processed

$stopped = 1;
kill 'STOP', $worker;

for (1 .. 100) {
	last if `ps -o stat= -p $worker 2>/dev/null` =~ /T/;
	select undef, undef, undef, 0.05;
}

skip 'worker process did not stop', 5
	unless `ps -o stat= -p $worker 2>/dev/null` =~ /T/;

# queue request 2 on the client connection first, then let the daemon's
# GOAWAY arrive on the cached upstream connection

$s->syswrite("GET /2 HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a");

select undef, undef, undef, 1.2;

kill 'CONT', $worker;
$stopped = 0;

$r = read_response($s);

like($r, qr/200 OK/, 'request 2 is 200');
like($r, qr/SEE-THIS2/, 'stale connection not reused, new one created');

# the cache item of the stale connection must be reusable and the
# connection it held must not be closed again

$r = http_get('/3');

like($r, qr/200 OK/, 'request 3 is 200');
like($r, qr/SEE-THIS2/, 'good connection reused after stale eviction');

# exactly one connection is left in the cache: the stale eviction must
# have decremented the "keepalive" counter

$r = http_get('/status/http/upstreams/');

my ($keepalive) = $r =~ /"keepalive"\s*:\s*(\d+)/;

is($keepalive, 1, 'keepalive counter matches cached connections');

}

###############################################################################

sub read_response {
	my ($s) = @_;

	my $buf = '';
	my $sel = IO::Select->new($s);

	while ($buf !~ /\x0d\x0a\x0d\x0a/) {
		$sel->can_read(10) or die "Timeout reading response\n";
		$s->sysread(my $chunk, 1024) or die "Can't read response: $!\n";
		$buf .= $chunk;
	}

	my ($clen) = $buf =~ /\x0d\x0aContent-Length:\s*(\d+)/i;
	my ($body) = split /\x0d\x0a\x0d\x0a/, $buf, 2;

	$body = '' unless defined $body;

	while (defined $clen && length($body) < $clen) {
		$sel->can_read(10) or die "Timeout reading response body\n";
		$s->sysread(my $chunk, 1024)
			or die "Can't read response body: $!\n";
		$buf .= $chunk;
		$body .= $chunk;
	}

	return $buf;
}

###############################################################################

sub http_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	my $ccount = 0;

	my $client;

	while ($client = $server->accept()) {
		$client->autoflush(1);
		$client->sysread(my $buf, 24) == 24 or next; # preface
		$ccount++;

		my $c = Test::Nginx::HTTP2->new(1, socket => $client,
			pure => 1, preface => "") or next;

		$c->h2_settings(0);
		$c->h2_settings(1);

		while (1) {
			my $frames = $c->read(all => [{ fin => 4 }]);
			my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
			last unless $frame;

			my $sid = $frame->{sid};
			my $uri = $frame->{headers}{':path'};

			$c->new_stream({ body_more => 1, headers => [
				{ name => ':status', value => '200' },
				{ name => 'content-length',
					value => length("SEE-THIS$ccount") },
			]}, $sid);
			$c->h2_body("SEE-THIS$ccount");

			if ($uri =~ m/stale/) {
				# let the client cache the connection, then
				# send GOAWAY and close it while the connection
				# is idle in the keepalive cache

				select undef, undef, undef, 0.7;
				$c->h2_goaway(0, $sid, 0);
				last;
			}
		}
	}
}

###############################################################################
