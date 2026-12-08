#!/usr/bin/perl

# (C) Maxim Dounin
# (C) 2023 Web Server LLC

# Tests for http proxy cache, the Vary header.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Utils qw/wait_for/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache gzip rewrite http_v3/)
	->has_daemon('openssl')
	->plan(12)->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/main     keys_zone=main:1m
                       inactive=1h;
    proxy_cache_path   %%TESTDIR%%/expire   keys_zone=expire:1m
                       inactive=1h;
    proxy_cache_path   %%TESTDIR%%/inactive keys_zone=inactive:1m
                       inactive=2s;
    proxy_cache_path   %%TESTDIR%%/bump     keys_zone=bump:1m
                       inactive=5s;
    proxy_cache_path   %%TESTDIR%%/cache-cold keys_zone=cold:1m
                       inactive=1h;

    proxy_cache_key    $uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Cache-Status $upstream_cache_status;

        location / {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;
            proxy_cache   main;
        }

        location /normalize/ {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;
            proxy_cache   main;
        }

        location /expire/ {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;
            proxy_cache   expire;
            proxy_ignore_headers Expires Cache-Control;
            proxy_cache_valid 200 2s;
        }

        location /inactive/ {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;
            proxy_cache   inactive;
            proxy_ignore_headers Expires Cache-Control;
            proxy_cache_valid 200 1h;
        }

        location /bump/ {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;
            proxy_cache   bump;
            proxy_ignore_headers Expires Cache-Control;
            proxy_cache_valid 200 2s;
        }

        location /replace/ {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;
            proxy_cache   expire;
            proxy_ignore_headers Expires Cache-Control;
            proxy_cache_valid 200 2s;
        }

        location /revalidate/ {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;
            proxy_cache   expire;
            proxy_ignore_headers Expires Cache-Control;
            proxy_cache_valid 200 2s;
            proxy_cache_revalidate on;
        }

        location /ignore/ {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;
            proxy_cache   main;
            proxy_ignore_headers Vary;
        }

        location /cold {
            proxy_pass    https://127.0.0.1:%%PORT_8999_UDP%%;
            proxy_http_version  3;
            proxy_cache   cold;
        }
    }

    server {
        ssl_certificate     localhost.crt;
        ssl_certificate_key localhost.key;

        listen       127.0.0.1:%%PORT_8999_UDP%% quic;
        server_name  localhost;

        gzip on;
        gzip_min_length 0;
        gzip_http_version 1.0;
        gzip_vary on;

        expires max;

        location / {
            if ($args = "novary") {
                return 200 "the only variant\n";
            }
        }

        location /asterisk {
            gzip off;
            add_header Vary "*";
        }

        location /complex {
            gzip off;
            add_header Vary ",, Accept-encoding , ,";
        }

        location /multi {
            gzip off;
            add_header Vary Accept-Encoding;
            add_header Vary Foo;
        }

        location /cold {
            expires max;
            add_header Vary $arg_vary;
            add_header Xtra $arg_xtra;
        }
    }
}

EOF

$t->write_file('index.html', 'SEE-THIS');
$t->write_file('asterisk', 'SEE-THIS');
$t->write_file('complex', 'SEE-THIS');
$t->write_file('multi', 'SEE-THIS');
$t->write_file('cold', 'SEE-THIS');

$t->prepare_ssl();

$t->run();

###############################################################################

subtest 'basic variants' => sub {
	like(get('/', 'gzip'), qr/MISS/ms, 'first request');
	like(get('/', 'gzip'), qr/HIT/ms, 'vary match cached');
	like(get('/', 'deflate'), qr/MISS/ms, 'vary mismatch');
	like(get('/', 'deflate'), qr/HIT/ms, 'vary mismatch cached');
	like(get('/', 'foo'), qr/MISS/ms, 'vary mismatch 2');
	like(get('/', 'foo'), qr/HIT/ms, 'vary mismatch 2 cached');
	like(get('/', 'gzip'), qr/HIT/ms, 'multiple representations cached');
};

subtest 'expiration' => sub {
	plan skip_all => 'long tests' unless $ENV{TEST_ANGIE_UNSAFE};

	# make sure all variants are properly expired

	like(get('/expire/', 'gzip'), qr/MISS/ms, 'expire first');
	like(get('/expire/', 'deflate'), qr/MISS/ms, 'expire second');

	wait_status('/expire/', 'gzip', qr/EXPIRED/ms, 'first expired');
	like(get('/expire/', 'gzip'), qr/HIT/ms, 'first cached after expire');

	wait_status('/expire/', 'deflate', qr/EXPIRED/ms, 'second variant expired');
	like(get('/expire/', 'deflate'), qr/HIT/ms, 'second cached after expire');
};

subtest 'inactive removal' => sub {
	plan skip_all => 'long tests' unless $ENV{TEST_ANGIE_UNSAFE};

	# make sure all variants are removed after inactive timeout

	my $dir = $t->testdir() . '/inactive';

	like(get('/inactive/', 'gzip'), qr/MISS/ms, 'inactive first');
	like(get('/inactive/', 'deflate'), qr/MISS/ms, 'inactive second');

	ok(cache_files($dir) > 0, 'inactive entries cached');
	wait_for(sub {!cache_files($dir)}, 'inactive entries purged', 15);

	like(get('/inactive/', 'gzip'), qr/MISS/ms, 'first inactive removed');
	like(get('/inactive/', 'deflate'), qr/MISS/ms, 'second variant removed');
};

subtest 'bump' => sub {
	plan skip_all => 'long tests' unless $ENV{TEST_ANGIE_UNSAFE};

	# check if the variant which was loaded first will be properly
	# removed if it's not requested (but another variant is requested
	# at the same time)

	like(get('/bump/', 'gzip'), qr/MISS/ms, 'bump first');
	like(get('/bump/', 'deflate'), qr/MISS/ms, 'bump second');

	wait_status('/bump/', 'deflate', qr/EXPIRED/ms, 'bump1');
	wait_status('/bump/', 'deflate', qr/EXPIRED/ms, 'bump2');
	wait_status('/bump/', 'deflate', qr/EXPIRED/ms, 'bump3');
	wait_status('/bump/', 'deflate', qr/EXPIRED/ms, 'bump4');

	TODO: {
		local $TODO = 'not yet';

		like(get('/bump/', 'gzip'), qr/MISS/ms,
			'first not bumped by second requests');
	}

	like(get('/bump/', 'deflate'), qr/HIT/ms, 'second variant cached');
};

subtest 'replace without Vary' => sub {
	# if a response without Vary is returned to replace previously returned
	# responses with Vary, make sure it is then used in all cases

	like(get('/replace/', 'gzip'), qr/MISS/, 'replace first');
	like(get('/replace/', 'deflate'), qr/MISS/, 'replace second');

	wait_status('/replace/?novary', 'deflate', qr/EXPIRED/, 'replace novary');
	like(get('/replace/?zztest', 'gzip'), qr/HIT/, 'all replaced');
};

subtest 'revalidate' => sub {
	# make sure revalidation of variants works fine

	like(get('/revalidate/', 'gzip'), qr/MISS/, 'revalidate first');
	like(get('/revalidate/', 'deflate'), qr/MISS/, 'revalidate second');

	wait_status('/revalidate/', 'gzip', qr/REVALIDATED/, 'revalidated first');
	like(get('/revalidate/', 'gzip'), qr/HIT/, 'revalidate first after');

	wait_status('/revalidate/', 'deflate', qr/REVALIDATED/,
		'revalidated second');
	like(get('/revalidate/', 'deflate'), qr/HIT/, 'revalidate second after');
};

subtest 'ignore Vary' => sub {
	# if the Vary header is ignored, cached version can be returned
	# regardless of request headers

	like(get('/ignore/', 'gzip'), qr/MISS/ms, 'another request');
	like(get('/ignore/', 'deflate'), qr/HIT/ms, 'vary ignored');
};

subtest 'complex Vary' => sub {
	# check parsing of Vary with multiple headers listed

	like(get('/complex', 'gzip'), qr/MISS/ms, 'vary complex first');
	like(get('/complex', 'deflate'), qr/MISS/ms, 'vary complex second');
	like(get('/complex', 'gzip'), qr/HIT/ms, 'vary complex first cached');
	like(get('/complex', 'deflate'), qr/HIT/ms, 'vary complex second cached');
};

subtest 'Vary asterisk' => sub {

	# From RFC 7231, "7.1.4. Vary",
	# http://tools.ietf.org/html/rfc7231#section-7.1.4:
	#
	#    A Vary field value of "*" signals that anything about the request
	#    might play a role in selecting the response representation, possibly
	#    including elements outside the message syntax (e.g., the client's
	#    network address).  A recipient will not be able to determine whether
	#    this response is appropriate for a later request without forwarding
	#    the request to the origin server.
	#
	# In theory, If-None-Match can be used to check if the representation
	# present in the cache is appropriate.  This seems to be only possible
	# with strong entity tags though, as representation with different
	# content codings may share the same weak entity tag.

	like(get('/asterisk', 'gzip'), qr/MISS/ms, 'vary asterisk first');
	like(get('/asterisk', 'gzip'), qr/MISS/ms, 'vary asterisk second');
};

subtest 'normalize' => sub {

	# From RFC 7234, "4.1. Calculating Secondary Keys with Vary",
	# http://tools.ietf.org/html/rfc7234#section-4.1:
	#
	#    The selecting header fields from two requests are defined to match if
	#    and only if those in the first request can be transformed to those in
	#    the second request by applying any of the following:
	#
	#    o  adding or removing whitespace, where allowed in the header field's
	#       syntax
	#
	#    o  combining multiple header fields with the same field name (see
	#       Section 3.2 of [RFC7230])
	#
	#    o  normalizing both header field values in a way that is known to
	#       have identical semantics, according to the header field's
	#       specification (e.g., reordering field values when order is not
	#       significant; case-normalization, where values are defined to be
	#       case-insensitive)
	#
	# Only whitespace normalization is currently implemented.

	like(get('/normalize/', 'foo, bar'), qr/MISS/ms, 'normalize first');
	like(get('/normalize/', 'foo,bar'), qr/HIT/ms, 'normalize whitespace');
	like(get('/normalize/', 'foo,,  ,bar , '), qr/HIT/ms, 'normalize empty');
	like(get('/normalize/', 'foobar'), qr/MISS/ms,
		'normalize no whitespace mismatch');

	TODO: {
		local $TODO = 'not yet';

		like(get('/normalize/', 'bar,foo'), qr/HIT/ms, 'normalize order');
	}
};

subtest 'multiple Vary headers' => sub {
	# Multiple Vary headers (ticket #1423).

	like(get('/multi', 'foo'), qr/MISS/ms, 'multi first');
	like(get('/multi', 'foo'), qr/HIT/ms, 'multi second');
	like(get('/multi', 'bar'), qr/MISS/ms, 'multi other');
};

subtest 'cold restart' => sub {
	# keep c->body_start when Vary changes (ticket #2029)

	# before 1.19.3, this prevented updating c->body_start of a main key
	# triggering "cache file .. has too long header" critical errors

	like(get1('/cold?vary=z', 'z:1'), qr/MISS/, 'cold initial');
	like(get1('/cold?vary=x,y', 'x:1'), qr/MISS/, 'change first');
	like(get1('/cold?vary=x,y', 'x:1'), qr/HIT/, 'change first cached');

	like(get1('/cold?vary=x,y&xtra=1', 'x:2'), qr/MISS/, 'change second');
	like(get1('/cold?vary=x,y&xtra=1', 'x:2'), qr/HIT/, 'change second cached');

	$t->stop();
	$t->run();

	# reset c->body_start when loading a secondary key variant

	# before 1.19.3, it was loaded using a variant stored with a main key
	# triggering "cache file .. has too long header" critical errors

	like(get1('/cold?vary=x,y', 'x:1'), qr/HIT/, 'cold first');
	like(get1('/cold?vary=x,y&xtra=1', 'x:2'), qr/HIT/, 'cold second');
};

$t->stop();

###############################################################################

sub get {
	my ($url, $enc) = @_;
	return http(<<EOF);
GET $url HTTP/1.1
Host: localhost
Connection: close
Accept-Encoding: $enc

EOF
}

sub get1 {
	my ($url, $extra) = @_;
	return http(<<EOF);
GET $url HTTP/1.1
Host: localhost
Connection: close
$extra

EOF
}

sub wait_status {
	my ($url, $enc, $match, $info) = @_;
	wait_for(sub { (get($url, $enc) // '') =~ $match }, $info, 10);
}

sub cache_files {
	my ($dir) = @_;

	opendir(my $dh, $dir) or return 0;
	my $n = grep { !/^\./ } readdir($dh);
	closedir($dh);

	return $n;
}

###############################################################################
