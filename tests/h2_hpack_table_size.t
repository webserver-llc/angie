#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HPACK dynamic table size update before first entry, HTTP/2.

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

my $t = Test::Nginx->new()->has(qw/http http_v2 rewrite/);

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

        location / {
            add_header X-Sent-Foo $http_x_foo always;
            return 200;
        }
    }
}

EOF

my %test_cases = (
	'no table size update'		=> \&no_table_size_update,
	'table size 0 first'		=> \&table_size_zero_first,
	'table size 32 first'		=> \&table_size_small_first,
	'table size 48 first'		=> \&table_size_evict_first,
	'table size 0 then 4096'	=> \&table_size_zero_regrow,
);

$t->plan(scalar keys %test_cases)->run();

$t->run_tests(\%test_cases);

###############################################################################

# RFC 7541, 4.2.  Maximum Dynamic Table Size
#   A change in the maximum size of the dynamic table is signaled via a
#   dynamic table size update (see Section 6.3).  This dynamic table size
#   update MUST occur at the beginning of the first header block following
#   the change to the dynamic table size.
#   The new maximum size MUST be lower than or equal to the limit
#   determined by the protocol using HPACK.

# A dynamic table size update received before the first entry was added
# to the dynamic table is applied as usual: entries are not kept in the
# table if the updated size is too small to hold them.  The decoder table
# then matches the table of the encoder, and entries that are not in the
# table cannot be referenced by index; such references MUST be treated
# as a decoding error, that is, a connection error of type COMPRESSION_ERROR.

# Positive control: an entry added without a table size update is kept
# in the dynamic table and can be referenced afterwards.

sub no_table_size_update {
	my ($s, $h);

	$s = Test::Nginx::HTTP2->new();
	send_req($s, undef, { name => 'x-foo', value => 'bar', mode => 2 });

	$h = response($s);
	is($h->{':status'}, '200', 'no size update - literal indexed');
	is($h->{'x-sent-foo'}, 'bar', 'no size update - header passed');

	send_req($s, undef, { name => 'x-foo', value => 'bar', mode => 0 });

	$h = response($s);
	is($h->{':status'}, '200', 'no size update - indexed reference');
	is($h->{'x-sent-foo'}, 'bar', 'no size update - entry in table');
}

# Dynamic table size update to 0 before the first entry: the entry is
# not kept in the dynamic table.

sub table_size_zero_first {
	my ($s, $h);

	$s = Test::Nginx::HTTP2->new();
	send_req($s, 0, { name => 'x-foo', value => 'bar', mode => 2 });

	$h = response($s);
	is($h->{':status'}, '200', 'size 0 first - request ok');
	is($h->{'x-sent-foo'}, 'bar', 'size 0 first - header passed');

	send_req($s, undef, { name => 'x-foo', value => 'bar', mode => 0 });

	is(goaway($s), 0x9, 'size 0 first - entry not in table');
}

# Dynamic table size update to 32 before the first entry: the entry does
# not fit into the requested size and is not kept in the dynamic table,
# even though it would fit into the default size.

sub table_size_small_first {
	my ($s, $h);

	$s = Test::Nginx::HTTP2->new();
	send_req($s, 32, { name => 'x-foo', value => 'bar', mode => 2 });

	$h = response($s);
	is($h->{':status'}, '200', 'size 32 first - request ok');
	is($h->{'x-sent-foo'}, 'bar', 'size 32 first - header passed');

	send_req($s, undef, { name => 'x-foo', value => 'bar', mode => 0 });

	is(goaway($s), 0x9, 'size 32 first - entry not in table');
}

# Dynamic table size update to 48 before the first entry: only one entry
# fits, the older entry is evicted to hold the new one.

sub table_size_evict_first {
	my ($s, $h);

	$s = Test::Nginx::HTTP2->new();
	send_req($s, 48, { name => 'x-foo', value => 'bar', mode => 2 },
		{ name => 'x-foo', value => 'baz', mode => 2 });

	$h = response($s);
	is($h->{':status'}, '200', 'size 48 first - request ok');

	send_req($s, undef, { name => 'x-foo', value => 'baz', mode => 0 });

	$h = response($s);
	is($h->{':status'}, '200', 'size 48 first - recent entry kept');
	is($h->{'x-sent-foo'}, 'baz', 'size 48 first - recent entry in table');

	send_req($s, undef, { name => 'x-foo', value => 'bar', mode => 0 });

	is(goaway($s), 0x9, 'size 48 first - old entry evicted');
}

# Dynamic table size update to 0 before the first entry, then the size
# is raised again: new entries are kept as usual.

sub table_size_zero_regrow {
	my ($s, $h);

	$s = Test::Nginx::HTTP2->new();
	send_req($s, 0, { name => 'x-foo', value => 'bar', mode => 2 });

	$h = response($s);
	is($h->{':status'}, '200', 'size 0 regrow - request ok');

	send_req($s, 4096, { name => 'x-foo', value => 'baz', mode => 2 });

	$h = response($s);
	is($h->{':status'}, '200', 'size 0 regrow - size raised');

	send_req($s, undef, { name => 'x-foo', value => 'baz', mode => 0 });

	$h = response($s);
	is($h->{':status'}, '200', 'size 0 regrow - new entry kept');
	is($h->{'x-sent-foo'}, 'baz', 'size 0 regrow - new entry in table');

	send_req($s, undef, { name => 'x-foo', value => 'bar', mode => 0 });

	is(goaway($s), 0x9, 'size 0 regrow - old entry not in table');
}

###############################################################################

# send a GET request with the specified dynamic table size update
# (if any) and extra request header fields

sub send_req {
	my ($s, $table_size, @headers) = @_;

	return $s->new_stream({
		table_size => $table_size,
		headers => [
			{ name => ':method', value => 'GET', mode => 0 },
			{ name => ':scheme', value => 'http', mode => 0 },
			{ name => ':path', value => '/', mode => 0 },
			{ name => ':authority', value => 'localhost', mode => 3 },
			@headers
		]
	});
}

# wait for a response and return its header fields

sub response {
	my ($s) = @_;
	my $sid = $s->{last_stream};

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;

	return defined $frame ? $frame->{headers} : {};
}

# wait for a GOAWAY frame and return its error code, if any

sub goaway {
	my ($s) = @_;

	my $frames = $s->read(all => [{ type => 'GOAWAY' }]);
	my ($frame) = grep { $_->{type} eq "GOAWAY" } @$frames;

	return defined $frame ? $frame->{code} : undef;
}

###############################################################################
