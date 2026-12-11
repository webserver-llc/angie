#!/usr/bin/perl

# (C) 2026 Web Server LLC

# A reused upstream HTTP/2 keepalive connection may already have received a
# GOAWAY (or receive one right after the request is sent).  In that case the
# request was not processed by the upstream and must be retried over a new
# connection instead of failing with 502.
#
# This test is deterministic: the daemon replies normally to the first request
# on a connection (so that the connection is cached), and refuses the next
# stream on that same connection with GOAWAY(last_stream_id = 1).
#
# A request with a buffered body is retried as well, since the body can be
# reproduced on the new connection.  A request sent with
# "proxy_request_buffering off" is retried only if its body was fully
# received (and thus buffered) before the request was passed upstream: a
# body still being streamed from the client may have been partially
# consumed and is not reproducible, so such a request fails instead (the
# same limitation as in ngx_http_upstream_next()).

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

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

    upstream backend {
        server 127.0.0.1:8081;
        keepalive 1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_http_version 2;

        location / {
            proxy_pass http://backend;
        }

        location /nobuf {
            proxy_request_buffering off;

            proxy_pass http://backend;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon);
$t->waitforsocket('127.0.0.1:' . port(8081));

$t->try_run('no proxy_http_version 2')->plan(7);

###############################################################################

# First request: served over a new connection, which is then cached.

like(http_get('/'), qr/200 OK/, 'request 1 is 200');

# Second request: reuses the cached connection, the daemon refuses the new
# stream with GOAWAY, nginx must reconnect and retry.

like(http_get('/'), qr/200 OK/, 'request 2 is 200 (retried)');

ok($t->grep_file('error.log', qr/retrying on a new connection/),
	'request was retried after goaway');

# Third request: a buffered request body is reproduced on the new
# connection, so the retry is allowed.

like(http_post('/'), qr/200 OK/, 'buffered body request is 200 (retried)');

# Fourth request: with proxy_request_buffering off the body is streamed
# to the upstream as it arrives from the client.  Here the whole body
# arrives together with the headers and is buffered, so the request is
# still safe to retry.

like(http_post('/nobuf'), qr/200 OK/,
	'fully received unbuffered body request is 200 (retried)');

# Fifth request: only a part of the body has been received when the
# GOAWAY arrives, so the body cannot be reproduced on a new connection
# and the request must not be retried.

my $s = IO::Socket::INET->new(
	Proto => 'tcp',
	PeerAddr => '127.0.0.1:' . port(8080)
) or die "Can't connect: $!\n";

$s->autoflush(1);

$s->syswrite("POST /nobuf HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
	. "Content-Length: 100\x0d\x0a\x0d\x0aABCD");

like(read_response($s), qr/502 Bad Gateway/,
	'partly streamed body request is not retried');

my $retries = $t->find_in_file('error.log', qr/retrying on a new connection/);
is($retries, 3, 'only reproducible requests were retried');

###############################################################################

sub read_response {
	my ($s) = @_;

	my $reply = '';

	while (IO::Select->new($s)->can_read(10)) {
		my $n = $s->sysread(my $chunk, 1024);
		last unless $n;
		$reply .= $chunk;
	}

	return $reply;
}

###############################################################################

sub http_post {
	my ($url) = @_;

	return http(<<EOF);
POST $url HTTP/1.0
Host: localhost
Content-Length: 4

ABCD
EOF
}

###############################################################################

sub http_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	) or die "Can't create listening socket: $!\n";

	my $client;

	while ($client = $server->accept()) {
		$client->autoflush(1);

		$client->sysread(my $buf, 24) == 24 or next; # preface

		my $c = Test::Nginx::HTTP2->new(1, socket => $client,
			pure => 1, preface => "") or next;

		$c->h2_settings(0);
		$c->h2_settings(1);

		my $n = 0;

		while (1) {
			my $frames = $c->read(all => [{ fin => 4 }]);
			my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
			last unless $frame;

			my $sid = $frame->{sid};

			if (++$n > 1) {
				# the reused connection was already closed by
				# GOAWAY; refuse this (new) stream
				$c->h2_goaway(0, 1, 0);
				last;
			}

			$c->new_stream({
				body_more => 1, headers => [
				{ name => ':status', value => '200' },
				{ name => 'content-length', value => 10 },
			]}, $sid);
			$c->h2_body('0123456789');
		}
	}
}
