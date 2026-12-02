#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HTTP/3 client response size check: zero-length DATA frames
# are allowed and do not affect the response size accounting, while
# responses whose DATA frames carry more data than specified in the
# "Content-Length" header are malformed (RFC 9114, Section 4.1.2) and
# must be rejected.  Data in a response with no content is discarded
# with a warning (RFC 9110, Section 6.4.1).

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

my $t = Test::Nginx->new()->has(qw/http proxy rewrite http_v3 sub cache/)
	->has(qw/upstream_keepalive/)->has_daemon('openssl')->plan(38);

$t->prepare_ssl();

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    # the response headers are sent to the client before the body
    # is processed; do not hold them in the postpone buffer

    postpone_output 0;

    proxy_cache_path   %%TESTDIR%%/cache  levels=1:2
                       keys_zone=NAME:1m;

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

        location /cached/ {
            proxy_http_version        3;
            proxy_cache               NAME;
            proxy_cache_valid         200 1m;

            add_header X-Cache-Status $upstream_cache_status;

            proxy_pass https://u/;
        }

        # "proxy_method Head" makes the proxy treat the reply as one
        # without content; the upstream, which matches the method name
        # case-sensitively, replies to the unknown method with a body

        location /head/ {
            proxy_http_version        3;
            proxy_method              Head;

            proxy_pass https://u/;
        }

        location /nobuf/head/ {
            proxy_http_version        3;
            proxy_buffering           off;
            proxy_method              Head;

            proxy_pass https://u/;
        }
    }

    server {
        ssl_certificate_key localhost.key;
        ssl_certificate localhost.crt;

        listen       127.0.0.1:%%PORT_8999_UDP%% quic;
        server_name  localhost;

        location / {
            add_header X-Connection $quic_connection;
            return 200 "";
        }

        # the body is made longer than "Content-Length" given in the
        # $arg_cl header; "sub_filter" is used to evict the automatically
        # generated "Content-Length" header

        location /data {
            sub_filter_types        *;
            sub_filter              "SEE-" "SEE-THIS-AND-MORE";

            add_header X-Connection $quic_connection;
            add_header content-length $arg_cl;

            return 200 "SEE-";
        }
    }
}

EOF

$t->run();

###############################################################################

my ($res, $c1, $c2, $warns, $errs);

# zero-length DATA frame in a response with "Content-Length: 0":
# such frames are allowed and do not disable keepalive

$warns = warn_count($t);

$res = http_get('/');
like($res, qr/^HTTP\/1\.1 200/, 'status is 200');
like($res, qr/\r\nContent-Length: 0\r\n/i, 'content-length is 0');
like($res, qr/\r\n\r\n\z/s, 'empty body');

($c1) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;

$res = http_get('/');
like($res, qr/^HTTP\/1\.1 200/, 'second response is 200');
($c2) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;
is($c2, $c1, 'second request reused upstream connection');

is(warn_count($t), $warns, 'no "upstream sent more data" message');

# DATA frame payload beyond "Content-Length": the response is malformed
# (RFC 9114, 4.1.2) and is rejected as an error

# the response headers are sent to the client before the body is
# processed (ngx_http_upstream_send_response), so the client receives the
# headers and no body: the error closes the connection before any
# payload of the over-long DATA frame is copied

$errs = err_count($t);

$res = http_get('/data?cl=4');
like($res, qr/^HTTP\/1\.1 200/, 'more data response headers sent');
like($res, qr/\r\n\r\n\z/s, 'more data response body not sent');

is(err_count($t), $errs + 1, 'more data error');

# the upstream connection is not reused after the rejected response

$res = http_get('/');
($c2) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;
isnt($c2, $c1, 'more data no upstream connection reuse');

# the same with proxy_buffering off

$errs = err_count($t);

$res = http_get('/nobuf/data?cl=4');
like($res, qr/^HTTP\/1\.1 200/, 'unbuffered more data response headers sent');
like($res, qr/\r\n\r\n\z/s, 'unbuffered more data response body not sent');
is(err_count($t), $errs + 1, 'unbuffered more data error');

# DATA frame payload with "Content-Length: 0" is malformed too

$errs = err_count($t);

$res = http_get('/data?cl=0');
like($res, qr/^HTTP\/1\.1 200/, 'zero content-length response headers sent');
like($res, qr/\r\n\r\n\z/s, 'zero content-length response body not sent');
is(err_count($t), $errs + 1, 'zero content-length error');

$errs = err_count($t);

$res = http_get('/nobuf/data?cl=0');
like($res, qr/^HTTP\/1\.1 200/,
	'unbuffered zero content-length response headers sent');
like($res, qr/\r\n\r\n\z/s,
	'unbuffered zero content-length response body not sent');
is(err_count($t), $errs + 1, 'unbuffered zero content-length error');

# the rejected response is not cached: every request must fail

$errs = err_count($t);

$res = http_get('/cached/data?cl=4');
like($res, qr/^HTTP\/1\.1 200/, 'cached more data response headers sent');
like($res, qr/\r\n\r\n\z/s, 'cached more data response body not sent');
is(err_count($t), $errs + 1, 'cached more data error');

$errs = err_count($t);

$res = http_get('/cached/data?cl=4');
like($res, qr/^HTTP\/1\.1 200/, 'cached more data response headers sent again');
like($res, qr/\r\n\r\n\z/s, 'cached more data response body not sent again');
is(err_count($t), $errs + 1, 'cached more data error again');

# DATA frame payload matching "Content-Length" exactly: the response is
# valid and is passed to the client

$warns = warn_count($t);

$res = http_get('/data?cl=17');
like($res, qr/^HTTP\/1\.1 200/, 'valid body status is 200');
like($res, qr/\r\nContent-Length: 17\r\n/i, 'valid body content-length is 17');
like($res, qr/\r\n\r\nSEE-THIS-AND-MORE\z/s, 'valid body passed to the client');

is(warn_count($t), $warns, 'no message for valid body');

# data in a response with no content is discarded with a warning and the
# response is delivered to the client (RFC 9110, 6.4.1)

$res = http_get('/');
($c1) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;

$warns = no_content_warn_count($t);
$errs = err_count($t);

$res = http_get('/head/');
like($res, qr/^HTTP\/1\.1 400/, 'no content response headers sent');
like($res, qr/\r\n\r\n\z/s, 'no content response body not sent');

is(no_content_warn_count($t), $warns + 1, 'no content warning');
is(no_content_err_count($t), 0, 'no content message is not an error');
is(err_count($t), $errs, 'no content no "more data" error');

# the upstream connection is not reused after the discarded body

$res = http_get('/');
($c2) = $res =~ m/\r\nX-Connection: (\d+)\r\n/i;
isnt($c2, $c1, 'no content no upstream connection reuse');

# the same with proxy_buffering off

$warns = no_content_warn_count($t);

$res = http_get('/nobuf/head/');
like($res, qr/^HTTP\/1\.1 400/, 'unbuffered no content response headers sent');
like($res, qr/\r\n\r\n\z/s, 'unbuffered no content response body not sent');
is(no_content_warn_count($t), $warns + 1, 'unbuffered no content warning');

###############################################################################

sub err_count {
	my ($t) = @_;
	my $log = $t->read_file('error.log');
	my $count = () = $log =~ /\[error\].*upstream sent more data/g;
	return $count;
}

sub warn_count {
	my ($t) = @_;
	my $log = $t->read_file('error.log');

	# the removed check logged the same message at the "warn" level
	my $count = () = $log =~ /\[(?:error|warn)\].*upstream sent more data/g;
	return $count;
}

sub no_content_err_count {
	my ($t) = @_;
	my $log = $t->read_file('error.log');
	my $count = () = $log =~
		/\[error\].*upstream sent data in a response with no content/g;
	return $count;
}

sub no_content_warn_count {
	my ($t) = @_;
	my $log = $t->read_file('error.log');
	my $count = () = $log =~
		/\[warn\].*upstream sent data in a response with no content/g;
	return $count;
}

###############################################################################
