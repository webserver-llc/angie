#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HTTP/2 headers of closed streams.
# Header fields of refused and reset streams are skipped, but their sizes
# are still validated and accounted against the "large_client_header_buffers"
# limit.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        http2 on;

        # refuse streams with a header block without END_STREAM sent
        # before the settings acknowledgment, to get headers of a closed
        # stream parsed

        http2_body_preread_size 1k;

        # keep the header limit low to verify accounting of skipped
        # headers against it

        large_client_header_buffers 2 1k;

        location / {
        }
    }
}

EOF

$t->write_file('index.html', 'SEE-THIS');

$t->plan(8)->run();

my @pseudo = (
	{ name => ':method', value => 'GET' },
	{ name => ':scheme', value => 'http' },
	{ name => ':path', value => '/' },
	{ name => ':authority', value => 'localhost' },
);

my %test_cases = (
	'skipped literals on refused stream'	=> \&test_refused_literals,
	'skipped dynamic table references'	=> \&test_refused_dynamic,
	'zero length skipped header name'	=> \&test_zero_name,
	'skipped headers within limit'		=> \&test_within_limit,
	'skipped headers over limit'		=> \&test_over_limit,
	'indexed name size accounted'		=> \&test_name_size,
	'skipped headers of reset stream'	=> \&test_reset_stream,
	'skipped header in continuation'	=> \&test_continuation,
);

$t->run_tests(\%test_cases);

###############################################################################

# header fields of a refused stream are skipped as a whole, without
# decoding; the connection stays usable

sub test_refused_literals {
	my ($s) = Test::Nginx::HTTP2->new(port(8080), pure => 1);

	my $sid = refused_stream($s, [
		{ name => ':method', value => 'GET', mode => 0 },
		{ name => 'x-skip-raw', value => 'skipped', mode => 4 },
		{ name => 'x-skip-never', value => 'skipped-too', mode => 6 },
		{ name => 'user-agent', value => 'not-a-browser', mode => 3 },
		{ name => 'accept', value => 'text/plain', mode => 5 },
		{ name => 'x-indexed', value => 'in-table', mode => 2 },
	]);

	is($s->rst_code($sid), 7, 'refused stream - REFUSED_STREAM');

	is($s->request_status({ headers => [ @pseudo,
		{ name => 'x-indexed', value => 'in-table', mode => 0 },
	] }), 200, 'connection alive, hpack state kept');
}

# dynamic table entries referenced on a closed stream are not decoded,
# but are still added when indexed; the hpack state stays in sync

sub test_refused_dynamic {
	my ($s) = Test::Nginx::HTTP2->new(port(8080), pure => 1);

	is($s->request_status({ headers => [ @pseudo,
		{ name => 'x-dyn', value => '', mode => 2 },
	] }), 200, 'dynamic table entry added');

	my $sid = refused_stream($s, [
		{ name => 'x-dyn', value => '', mode => 0 },
		{ name => 'x-dyn', value => 'other', mode => 3 },
		{ name => 'x-dyn', value => 'never', mode => 5 },
		{ name => 'x-probe', value => 'v', mode => 4 },
		{ name => 'x-added', value => 'on-closed', mode => 2 },
	]);

	is($s->rst_code($sid), 7, 'refused stream - REFUSED_STREAM');

	is($s->request_status({ headers => [ @pseudo,
		{ name => 'x-added', value => 'on-closed', mode => 0 },
	] }), 200, 'connection alive, hpack state kept');
}

# a skipped literal header with zero name length is a connection error,
# just like on a live stream

sub test_zero_name {
	my ($s) = Test::Nginx::HTTP2->new(port(8080), pure => 1);

	is($s->request_status(), 200, 'request');

	my $sid = refused_stream($s, [
		{ name => '', value => 'v', mode => 4 },
	]);

	is($s->rst_code($sid), 7, 'refused stream - REFUSED_STREAM');
	is($s->goaway_code(), 1, 'zero name length - PROTOCOL_ERROR');
}

# sizes of skipped headers are accounted against the header limit,
# both literal names and names taken from the hpack table

sub test_within_limit {
	my ($s) = Test::Nginx::HTTP2->new(port(8080), pure => 1);

	is($s->request_status({ headers => [ @pseudo,
		{ name => 'x' x 500, value => '', mode => 2 },
	] }), 200, 'dynamic table entry added');

	my $sid = refused_stream($s, [
		{ name => 'x' x 500, value => '', mode => 0 },
		{ name => 'x' x 300, value => 'v' x 700, mode => 4 },
		{ name => 'x' x 200, value => 'v' x 300, mode => 4 },
	]);

	is($s->rst_code($sid), 7, 'refused stream - REFUSED_STREAM');
	is($s->request_status(), 200, 'skipped headers within limit');
}

# a skipped header that does not fit the header limit is rejected

sub test_over_limit {
	my ($s) = Test::Nginx::HTTP2->new(port(8080), pure => 1);

	my $sid = refused_stream($s, [
		{ name => 'x' x 200, value => 'v' x 800, mode => 4 },
		{ name => 'x' x 200, value => 'v' x 800, mode => 4 },
		{ name => 'x' x 200, value => 'v' x 800, mode => 4 },
	]);

	is($s->rst_code($sid), 7, 'refused stream - REFUSED_STREAM');
	is($s->goaway_code(), 11, 'skipped headers over limit - '
		. 'ENHANCE_YOUR_CALM');
}

# the size of an indexed header name is accounted when the header
# is skipped

sub test_name_size {
	my ($s) = Test::Nginx::HTTP2->new(port(8080), pure => 1);

	is($s->request_status({ headers => [ @pseudo,
		{ name => 'x' x 600, value => '', mode => 2 },
	] }), 200, 'dynamic table entry added');

	my $sid = refused_stream($s, [
		{ name => 'x' x 600, value => 'v' x 600, mode => 3 },
		{ name => 'x' x 600, value => 'v' x 600, mode => 3 },
	]);

	is($s->goaway_code(), 11, 'indexed name size accounted - '
		. 'ENHANCE_YOUR_CALM');
}

# remaining headers are skipped after the stream has been rejected
# in the middle of the header block

sub test_reset_stream {
	my ($s) = Test::Nginx::HTTP2->new(port(8080));

	is($s->request_status({ headers => [
		{ name => ':method', value => '', mode => 4 },
		{ name => 'x-skip', value => 'v', mode => 4 },
		{ name => 'user-agent', value => 'v', mode => 3 },
	] }), 400, 'request rejected');

	is($s->request_status(), 200, 'connection alive after skipped headers');
}

# a skipped header split across CONTINUATION frames

sub test_continuation {
	my ($s) = Test::Nginx::HTTP2->new(port(8080), pure => 1);

	my $sid = refused_stream($s, [
		{ name => 'x' x 100, value => 'v' x 100, mode => 4 },
	], { continuation => [5] });

	is($s->rst_code($sid), 7, 'refused stream - REFUSED_STREAM');
	is($s->request_status(), 200, 'skipped header split across frames');
}

###############################################################################

# a stream refused by the server: a header block without END_STREAM
# sent before the settings acknowledgment

sub refused_stream {
	my ($s, $headers, $extra) = @_;

	$extra = {} unless defined $extra;

	return $s->new_stream({ %$extra, body_more => 1, headers => $headers });
}

###############################################################################
