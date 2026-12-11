#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for reusing a cached HTTP/2 upstream connection after the proxied
# server has sent a GOAWAY frame.  Such a connection must not be reused; the
# request must be sent over a new upstream connection instead.
#
# The daemon deliberately keeps the connection open after sending GOAWAY and
# answers 500 to any stream received on a "drained" connection, which makes
# the buggy behavior visible.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy upstream_keepalive/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server 127.0.0.1:8081;

        keepalive 1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_http_version        2;
            proxy_next_upstream       off;

            proxy_pass http://u;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon);
$t->waitforsocket('127.0.0.1:' . port(8081));

$t->try_run('no proxy_http_version 2')->plan(9);

###############################################################################

my ($r, $n, $n2);

# sanity: cached connections are reused when there is no GOAWAY

$r = http_get('/normal/1');
like($r, qr/SEE-THIS\d+/, 'no GOAWAY - request 1 is 200');
($n) = $r =~ /SEE-THIS(\d+)/;

$r = http_get('/normal/2');
like($r, qr/SEE-THIS\d+/, 'no GOAWAY - request 2 is 200');
($n2) = $r =~ /SEE-THIS(\d+)/;
is($n2, $n, 'no GOAWAY - connection reused');

# GOAWAY sent in the middle of a request: the connection must not be reused

$r = http_get('/goaway/1');
like($r, qr/SEE-THIS\d+/, 'GOAWAY during request - request 1 is 200');
($n) = $r =~ /SEE-THIS(\d+)/;

$r = http_get('/goaway/2');
like($r, qr/SEE-THIS\d+/, 'GOAWAY during request - request 2 is 200');
($n2) = $r =~ /SEE-THIS(\d+)/;
ok(defined $n2 && $n2 != $n, 'GOAWAY during request - connection not reused');

# GOAWAY sent while the connection is idle in the keepalive cache

$r = http_get('/idle/1');
like($r, qr/SEE-THIS\d+/, 'idle GOAWAY - request 1 is 200');
($n) = $r =~ /SEE-THIS(\d+)/;

select undef, undef, undef, 0.6;

$r = http_get('/idle/2');
like($r, qr/SEE-THIS\d+/, 'idle GOAWAY - request 2 is 200');
($n2) = $r =~ /SEE-THIS(\d+)/;
ok(defined $n2 && $n2 != $n, 'idle GOAWAY - connection not reused');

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

		my $drained = 0;

		while (1) {
			my $frames = $c->read(all => [{ fin => 4 }]);
			my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
			last unless $frame;

			my $sid = $frame->{sid};
			my $uri = $frame->{headers}{':path'};

			if ($drained) {
				# new stream on a connection we already GOAWAY'd
				$c->new_stream({ body_more => 1, headers => [
					{ name => ':status', value => '500' },
					{ name => 'x-connection',
						value => $ccount, mode => 2 },
				]}, $sid);
				$c->h2_body("REUSED$ccount");
				next;
			}

			if ($uri =~ m/goaway/) {
				# GOAWAY before the response, connection kept open
				$c->h2_goaway(0, $sid, 0);
				$drained = 1;
			}

			$c->new_stream({ body_more => 1, headers => [
				{ name => ':status', value => '200' },
				{ name => 'x-connection',
					value => $ccount, mode => 2 },
			]}, $sid);
			$c->h2_body("SEE-THIS$ccount");

			if ($uri =~ m/idle/) {
				# let the client cache the connection, then GOAWAY it
				select undef, undef, undef, 0.3;
				$c->h2_goaway(0, $sid, 0);
				$drained = 1;
			}
		}
	}
}

###############################################################################
