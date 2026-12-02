#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HTTP/3 client upstream response with a trailer block
# following the message body: the trailer block is skipped and the
# response is passed to the client, while the response body size is
# checked against the "Content-Length" header field: a body shorter
# than specified is malformed (RFC 9114, Section 4.1.2) and must be
# rejected.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite http_v3 sub/)
	->has(qw/upstream_keepalive/)->has_daemon('openssl')->plan(21);

$t->prepare_ssl();

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    # the response headers are sent to the client before the body
    # is processed; do not hold them in the postpone buffer

    postpone_output 0;

    upstream u {
        server 127.0.0.1:%%PORT_8999_UDP%%;

        keepalive 1;
    }

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        location / {
            proxy_http_version        3;

            proxy_pass https://u;
        }

        location /nobuf/ {
            proxy_http_version        3;
            proxy_buffering           off;

            proxy_pass https://u/;
        }

        # tiny buffers: every byte of the response body is received
        # by the copy filter in a separate buffer, so a trailer frame
        # is split between the buffers right after its type

        location /split/ {
            proxy_http_version        3;
            proxy_buffer_size         512;
            proxy_buffers             514 1;
            proxy_busy_buffers_size   512;

            proxy_pass https://u/;
        }
    }

    server {
        ssl_certificate_key localhost.key;
        ssl_certificate localhost.crt;

        listen       127.0.0.1:%%PORT_8999_UDP%% quic;
        server_name  localhost;

        location / {
            add_header X-Connection \$quic_connection;

            return 200 "";
        }

        # the body is \$arg_pad bytes longer than "SEE-" and after
        # sub_filter is \$arg_pad bytes longer than 17, while \$arg_cl
        # is its expected size; the response ends with a trailer block

        location /datatr {
            sub_filter_types        *;
            sub_filter              "SEE-" "SEE-THIS-AND-MORE";

            add_trailer             X-Var \$host;

            add_header X-Connection \$quic_connection;
            add_header content-length \$arg_cl;

            return 200 "SEE-\$arg_pad";
        }
    }
}

EOF

$t->run();

###############################################################################

my ($res, $warns, $c1, $c2, $cancels);

# a trailer block following the message body that matches
# "Content-Length" exactly: the response is valid, the trailer
# block is discarded and the body is passed to the client

$warns = warn_count($t);

$res = http_get('/datatr?cl=17');
like($res, qr/^HTTP\/1\.1 200/, 'trailers valid body status is 200');
like($res, qr/\r\nContent-Length: 17\r\n/i,
	'trailers valid body content-length is 17');
like($res, qr/\r\n\r\nSEE-THIS-AND-MORE\z/s,
	'trailers valid body passed to the client');

is(warn_count($t), $warns, 'no error for valid body with trailers');

# the upstream connection is reused after the valid response

($c1) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;

$res = http_get('/');
($c2) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;
is($c2, $c1, 'valid body with trailers reuses upstream connection');

# the discarded trailer field section is signaled to the encoder
# with a QPACK Stream Cancellation instruction (RFC 9204, 2.2.2.2);
# the debug log is checked because the instruction itself is not
# observable on the wire in these tests

SKIP: {
	skip 'debug log required', 1 unless $t->has_module('debug');

	$cancels = cancel_count($t);

	http_get('/datatr?cl=17');

	is(cancel_count($t), $cancels + 1,
		'stream cancellation sent for discarded trailers');
}

# a message body shorter than "Content-Length": the sum of the DATA
# frame lengths received does not match "Content-Length"; since the
# response is followed by a trailer block, this is not a truncated
# response, such a response is malformed (RFC 9114, 4.1.2) and is
# rejected as an error

# the response headers are sent to the client before the body is
# processed (ngx_http_upstream_send_response), so the client receives the
# headers and at most a part of the body before the connection is
# closed by the error

$warns = warn_count($t);

$res = http_get('/datatr?cl=100');
like($res, qr/^HTTP\/1\.1 200/, 'less data response headers sent');
like($res, qr/\r\n\r\n.{0,17}\z/s, 'less data response body incomplete');

is(warn_count($t), $warns + 1, 'less data error');

# the upstream connection is not reused after the rejected response

$res = http_get('/');
($c2) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;
isnt($c2, $c1, 'less data no upstream connection reuse');

# the same with proxy_buffering off

$warns = warn_count($t);

$res = http_get('/nobuf/datatr?cl=100');
like($res, qr/^HTTP\/1\.1 200/, 'unbuffered less data response headers sent');
like($res, qr/\r\n\r\n.{0,17}\z/s,
	'unbuffered less data response body incomplete');
is(warn_count($t), $warns + 1, 'unbuffered less data error');

# a valid response with a trailer block, proxy_buffering off

$warns = warn_count($t);

$res = http_get('/nobuf/datatr?cl=17');
like($res, qr/^HTTP\/1\.1 200/, 'unbuffered trailers valid body status is 200');
like($res, qr/\r\n\r\nSEE-THIS-AND-MORE\z/s,
	'unbuffered trailers valid body passed to the client');

is(warn_count($t), $warns, 'unbuffered no error for valid body with trailers');

# the trailer frame is received by the copy filter byte-by-byte with
# tiny proxy buffers: the frame type is received in a separate buffer,
# and its length and payload must not be parsed as new frames

$warns = warn_count($t);

my $pad = 'P' x 496;

$res = http_get('/split/datatr?cl=513&pad=' . $pad);
like($res, qr/^HTTP\/1\.1 200/, 'split trailers valid body status is 200');
like($res, qr/\r\n\r\nSEE-THIS-AND-MORE\Q$pad\E\z/s,
	'split trailers valid body passed to the client');

is(warn_count($t), $warns, 'no error for valid body with split trailers');

# the upstream connection is reused after the valid response

($c1) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;

$res = http_get('/');
($c2) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;
is($c2, $c1, 'split trailers reuses upstream connection');

# a body shorter than "Content-Length" followed by a split trailer
# block is rejected when the trailer frame is complete

$warns = warn_count($t);

http_get('/split/datatr?cl=600&pad=' . $pad);
is(warn_count($t), $warns + 1, 'split less data error');

###############################################################################

sub warn_count {
	my ($t) = @_;
	my $log = $t->read_file('error.log');
	my $count = () = $log =~ /\[error\].*upstream sent less data/g;
	return $count;
}

sub cancel_count {
	my ($t) = @_;
	my $log = $t->read_file('error.log');
	my $count = () = $log =~ /http3 send stream cancellation/g;
	return $count;
}

###############################################################################
