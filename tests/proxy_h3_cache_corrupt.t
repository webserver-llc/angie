#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HTTP/3 proxy cache: a cached HTTP/3 response with a corrupted
# QPACK header block must be rejected gracefully and must not crash the
# worker.
#
# A cached HTTP/3 response is produced by proxying to a real HTTP/3
# upstream with "proxy_http_version 3"; the cached QPACK header block is
# then corrupted on disk (the crc32 checksum covers the cache key only).
# Such a response is parsed through a fake stub connection, which is not
# a QUIC connection: before the fix, any connection finalization
# requested while parsing the cached headers reached the QUIC layer with
# a NULL QUIC connection and crashed the worker, and parse allocations
# were made from the long living client connection pool instead of the
# request pool.
#
# Connection finalization while parsing a cached header block is
# requested when the required QPACK insert count is beyond the dynamic
# table and the number of blocked streams has reached the
# "http3_max_concurrent_streams" limit.  The limit is resolved from the
# virtual server selected by the request ":authority", so a server with
# "http3_max_concurrent_streams 0" is used to reach the finalization
# with a single blocked stream; the same corrupted entry is also
# requested via the default server to cover the blocked stream path
# itself.
#
# Either way the request must succeed: the cached entry is rejected
# with "cache file ... contains invalid header" and the response is
# taken from the upstream server instead.  The requested connection
# finalization on the stub is expected to be logged with the
# "quic finalize connection is missing quic" alert and has no other
# visible effect.

use strict;
use warnings;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::More;
use Test::Nginx;
use Test::Nginx::HTTP3;

use File::Find;

select STDERR;
$| = 1;

select STDOUT;
$| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy cryptx cache/)
	->has_daemon('openssl');

$t->prepare_ssl();

# each request with the corrupted cache entry logs expected errors:
# the entry is rejected as invalid, and the attempted connection
# finalization on the stub (not a QUIC connection) is logged as well
$t->skip_errors_check('crit', 'cache file .* contains invalid header');
$t->skip_errors_check('alert', 'quic finalize connection is missing quic');

my $d = $t->testdir();

$t->write_file('body.txt', 'body ok');

$t->plan(7);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;
worker_processes 1;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  default;

        location /w/ {
            proxy_http_version 3;
            proxy_pass https://u/1;
            proxy_cache one;
            proxy_cache_key $arg_k;
            proxy_cache_valid 200 1h;
        }

        location /h/ {
            proxy_http_version 3;
            proxy_pass https://u/1;
            proxy_cache one;
            proxy_cache_key $arg_k;
            proxy_cache_valid 200 1h;
            proxy_no_cache 1;
            add_header X-Cache-Status $upstream_cache_status;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  zero;

        # the stub connection resolves "http3_max_concurrent_streams"
        # from the virtual server of the request being processed

        http3_max_concurrent_streams 0;

        location /h/ {
            proxy_http_version 3;
            proxy_pass https://u/1;
            proxy_cache one;
            proxy_cache_key $arg_k;
            proxy_cache_valid 200 1h;
            proxy_no_cache 1;
            add_header X-Cache-Status $upstream_cache_status;
        }
    }

    upstream u {
        server 127.0.0.1:%%PORT_8981_UDP%%;
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;

        location /1 {
            root %%TESTDIR%%;
            try_files /body.txt =404;
        }
    }
}

EOF

$t->run();

###############################################################################

# populate the cache with a real HTTP/3 response

my ($status, $body, $hdrs) = h3_get('/w/one?k=1', 'default');
is($status, '200', 'cache populated');
is($body, 'body ok', 'cache populated body');

sleep(1);

my $cf = find_cache();
ok(defined $cf, 'cache file found');
ok(corrupt_cache($cf) == 1, 'cache file corrupted');

# the corrupted entry is served through the stub connection; parsing it
# must not crash the worker, the response must come from the upstream

($status, $body, $hdrs) = h3_get('/h/one?k=1', 'zero');
is($status, '200', 'corrupted entry, blocked streams limit is zero');
note("x-cache-status=" . ($hdrs->{'x-cache-status'} // 'none'));

($status, $body, $hdrs) = h3_get('/h/one?k=1', 'default');
is($status, '200', 'corrupted entry, blocked stream path');
note("x-cache-status=" . ($hdrs->{'x-cache-status'} // 'none'));

# the worker is still alive

($status, $body, $hdrs) = h3_get('/h/one?k=1', 'zero');
is($status, '200', 'worker alive');

###############################################################################

sub h3_get {
	my ($path, $host) = @_;

	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ path => $path, host => $host });

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($status, $body, $hdrs) = (undef, '', {});

	for my $frame (@$frames) {
		next if ref $frame ne 'HASH';

		if (($frame->{type} // '') eq 'HEADERS'
			&& defined $frame->{headers})
		{
			$status = $frame->{headers}{':status'};
			$hdrs = $frame->{headers};
		}

		if (($frame->{type} // '') eq 'DATA') {
			$body .= $frame->{'data'} // '';
		}
	}

	return ($status, $body, $hdrs);
}

sub find_cache {
	my @files;

	find(sub { push @files, $File::Find::name if -f $_ }, "$d/cache");

	for my $f (@files) {
		my $buf = read_file($f);
		return $f if index($buf, "\nKEY: ") >= 0;
	}

	return undef;
}

sub corrupt_cache {
	my ($f) = @_;

	my $buf = read_file($f);

	my $keypos = index($buf, "\nKEY: ");
	die "no cache key" if $keypos < 0;

	my $eol = index($buf, "\n", $keypos + 1);
	die "no cache key end" if $eol < 0;

	my $fbeg = $eol + 1;
	die "no cached frame" if substr($buf, $fbeg, 1) ne "\x01";

	# skip the cached frame type and its varint length to reach
	# the QPACK field section prefix

	my $p = $fbeg + 1;
	my $ch0 = ord(substr($buf, $p, 1));
	$p++;

	my $n = 1 << (($ch0 & 0xc0) >> 6);
	for my $i (1 .. $n - 1) {
		$p++;
	}

	# rewrite the prefix: required insert count 1, base 0, that is,
	# a header block referencing an empty dynamic table

	substr($buf, $p, 1) = "\x02";
	substr($buf, $p + 1, 1) = "\x00";

	open my $out, '>', $f or die "open $f: $!";
	binmode $out;
	print $out $buf;
	close $out;

	return 1;
}

sub read_file {
	my ($f) = @_;

	open my $in, '<', $f or die "open $f: $!";
	binmode $in;
	my $buf;
	{ local $/; $buf = <$in>; }
	close $in;

	return $buf;
}

###############################################################################
