#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for http proxy module, HTTP/3 upstream: read error on a QUIC stream
# while proxying a response without buffering.
#
# The backend side proxy passes a truncated response to its HTTP/3 client:
# it sends the response headers and a part of the declared body, then closes
# the connection, which makes the backend reset the QUIC stream in the middle
# of the response body.
#
# The client side proxy passes the response with "proxy_buffering off".
# When a downstream connection does not accept response data at once, the
# response is left in busy buffers and the upstream read loop is entered
# again on the stream error.  Previously ngx_quic_stream_recv() returned
# NGX_ERROR without updating read event flags, so the loop never terminated
# and a worker process spun at 100% CPU.
#
# The slow downstream is emulated by a client connection which does not
# read the response until the stream is reset.  The socket buffers are
# deliberately kept small: the socket send buffer by the "sndbuf"
# parameter of the "listen" directive and the socket receive buffer by
# SO_RCVBUF on the client socket.  The response body is much larger
# than both, so the body cannot be flushed to the socket at once and is
# left in busy buffers.  Without these limits the kernel buffers may
# grow (receive buffer autotuning) and absorb the whole body, hiding
# the problem.  Note that "limit_rate" cannot be used for this: it is
# intentionally disabled for non-buffered upstream responses.
#
# With the fix the request is terminated cleanly: the client gets the
# response headers and the body part received before the stream was reset.
# A 502 status cannot be returned to the client at this point since the
# response headers have already been sent.

###############################################################################

use warnings;
use strict;

use IO::Socket::INET;
use Socket qw/ CRLF SOL_SOCKET SO_RCVBUF /;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

# amount of body data sent before the connection is closed; the response
# declares much more, so the body is truncated in the middle; the body is
# larger than the socket buffers of a client that does not read it, so it
# cannot be flushed downstream at once and is left in busy buffers

my $sent = 524288;
my $declared = 2097152;

# the body is sent in two halves to see which part of it has reached
# the client before the stream was reset

my $half = $sent / 2;

# the expected body: the whole "A" part followed by any number of "B"
# bytes (the "B" part may be truncated); big regex quantifiers are not
# portable, as some perl versions fail on quantifiers over 65534, so
# the "A" part is expressed as a number of small chunks

my $achunks = $half / 1024;
my $body_re = qr/^(?:A{1024}){$achunks}B*$/s;

my $t = Test::Nginx->new()->has(qw/http proxy http_v3/)
	->has_daemon('openssl')->plan(7);

$t->prepare_ssl();

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server 127.0.0.1:%%PORT_8999_UDP%%;
    }

    server {
        listen       127.0.0.1:8080 sndbuf=4k;
        server_name  localhost;

        location /limited {
            proxy_pass https://u;
            proxy_http_version 3;

            proxy_buffering off;

            # the buffer must be larger than the body part received to
            # keep the upstream read loop looking for more data
            proxy_buffer_size 1m;
            proxy_buffers 4 1m;
            proxy_busy_buffers_size 1m;
        }

        # the same with an eager downstream connection

        location /eager {
            proxy_pass https://u;
            proxy_http_version 3;

            proxy_buffering off;
            proxy_buffer_size 1m;
            proxy_buffers 4 1m;
            proxy_busy_buffers_size 1m;
        }
    }

    server {
        ssl_certificate_key localhost.key;
        ssl_certificate localhost.crt;

        listen       127.0.0.1:%%PORT_8999_UDP%% quic;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
            proxy_buffering off;
        }
    }
}

EOF

$t->run_daemon(\&truncate_daemon, $t, port(8081));

$t->run();

###############################################################################

my ($res, $body);

# the regression case: the upstream QUIC stream is reset while the response
# is being proxied without buffering and busy buffers are not empty; without
# the fix the worker spins in an infinite loop and the client never gets
# the response complete

my $s = IO::Socket::INET->new(
	Proto => 'tcp',
	PeerAddr => '127.0.0.1:' . port(8080),
) or die "Can't connect to nginx: $!\n";

# do not read the response until the upstream stream is reset; shrink
# the socket receive buffer (and thus the TCP window) and keep it fixed
# (an explicitly set buffer is not autotuned), so that the response body
# cannot be absorbed by the socket buffers and is left in busy buffers

setsockopt($s, SOL_SOCKET, SO_RCVBUF, pack('i', 32768));

$s->print('GET /limited HTTP/1.0' . CRLF . 'Host: localhost' . CRLF . CRLF);

select undef, undef, undef, 2.5;

$res = http_read($s);

diag('no response received: the worker is likely stuck in the infinite'
	. ' loop')
	if $res eq '';

like($res, qr/HTTP\/1\.1 200/, 'limited: response is 200');

($body) = $res =~ /\x0d\x0a\x0d\x0a(.*)$/s;
$body = '' unless defined $body;
like($body, $body_re, 'limited: body received intact');
cmp_ok(length($body), '<', $declared, 'limited: body truncated');

# the same request with an eager downstream connection

$res = http_get('/eager');
$res = '' unless defined $res;
like($res, qr/HTTP\/1\.1 200/, 'eager: response is 200');

($body) = $res =~ /\x0d\x0a\x0d\x0a(.*)$/s;
$body = '' unless defined $body;
like($body, $body_re, 'eager: body received intact');
cmp_ok(length($body), '<', $declared, 'eager: body truncated');

# the truncation itself is reported by the backend side proxy

like($t->read_file('error.log'), qr/upstream prematurely closed connection/,
	'truncated upstream response logged');

###############################################################################

# read the whole response from a socket; the connection is expected to
# be closed by nginx when the truncated response is over

sub http_read {
	my ($s) = @_;
	my $reply;

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		local $SIG{PIPE} = sub { die "sigpipe\n" };
		alarm(8);

		local $/;
		$reply = $s->getline();

		$s->close();

		alarm(0);
	};
	alarm(0);

	return '' if $@;

	$reply = '' unless defined $reply;

	return $reply;
}

# backend helper: sends the response headers and a part of the declared
# body, then closes the connection in the middle of the body

sub truncate_daemon {
	my ($t, $port) = @_;

	my $server = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Proto     => 'tcp',
		Listen    => 5,
		Reuse     => 1,
		NoDelay  => 1,
	) or die "Can't create truncating server socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $buf = '';
		while ($buf !~ /\x0d\x0a\x0d\x0a/) {
			my $n = $client->sysread($buf, 1024, length($buf));
			last unless $n;
		}

		my $data = 'HTTP/1.1 200 OK' . CRLF
			. 'Content-Length: ' . $declared . CRLF . CRLF
			. ('A' x ($sent / 2)) . ('B' x ($sent / 2));

		my $off = 0;
		while ($off < length($data)) {
			my $n = $client->syswrite($data, length($data) - $off, $off);
			last unless $n;
			$off += $n;
		}

		# keep the connection open for a while to let the response data
		# reach the client side proxy before the stream is reset, then
		# close the connection in the middle of the declared body

		select undef, undef, undef, 1;

		$client->close;
	}
}

###############################################################################
