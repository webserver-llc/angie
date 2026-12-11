#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Regression tests for stream_rdp_preread module.
# The RDP cookie is extracted from a TPKT packet; verify that the parser
# handles cookies ending exactly at the packet boundary, waits for the
# complete TPKT packet without reading bytes that have not been received
# yet, and does not read past the packet end when scanning the cookie.
# The minimal TPKT length boundary (4 + 7 + "Cookie:" + CRLF == 20) is
# pinned via the debug log: an empty cookie value at len == 20 is valid
# and must not be reported as "empty cookie", while len == 19 must be.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return stream_rdp_preread/)
	->plan(14)->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
	%%TEST_GLOBALS_STREAM%%

	rdp_preread on;

	server {
		listen 127.0.0.1:8081;
		return $rdp_cookie;
	}

	server {
		listen 127.0.0.1:8082;
		return $rdp_cookie_mstshash;
	}
}

EOF

$t->run();

###############################################################################

my ($p, $r, $s);

# cookie CRLF is the last thing in the TPKT packet, nothing follows it

$p = rdp_packet("Cookie: mstshash=angie\r\n");

$r = send_packet($p, port(8081));
is($r, 'mstshash=angie', 'cookie at packet boundary');

$r = send_packet($p, port(8082));
is($r, 'angie', 'named cookie at packet boundary');

# spaces between "Cookie:" and value are skipped

$p = rdp_packet("Cookie:   mstshash=angie\r\n");

$r = send_packet($p, port(8081));
is($r, 'mstshash=angie', 'cookie after spaces');

# minimal TPKT with an empty cookie value: 4 + 7 + "Cookie:" + CRLF
# == 20 bytes; such packet is valid and must not be rejected as
# "empty cookie" (see the debug log check below)

$p = rdp_packet("Cookie:\r\n");

$r = send_packet($p, port(8081));
is($r, '', 'empty cookie value at len 20');

# a packet one byte shorter (len == 19) is rejected as "empty cookie"

$p = rdp_packet("Cookie:\r");

$r = send_packet($p, port(8081));
is($r, '', 'cookie at len 19 rejected');

# the trailing LF is the last byte of the TPKT packet: it must not be
# read before it is actually received

$s = stream('127.0.0.1:' . port(8081));
$p = rdp_packet("Cookie: mstshash=angie\r\n");

$s->write(substr($p, 0, -1));
is($s->read(read_timeout => 1), undef, 'incomplete packet not processed');

$s->write(substr($p, -1));
is($s->read(), 'mstshash=angie', 'cookie parsed after full packet');

# the whole TPKT packet must be received even if the cookie is complete

$s = stream('127.0.0.1:' . port(8081));
$p = rdp_packet("Cookie: mstshash=angie\r\n",
	pack('C*', 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00));

$s->write(substr($p, 0, -1));
is($s->read(read_timeout => 1), undef, 'incomplete TPKT not processed');

$s->write(substr($p, -1));
is($s->read(), 'mstshash=angie', 'cookie parsed after full TPKT');

# spaces fill the cookie to the end of the packet: no room for CRLF,
# scanning must stop at the packet end

$p = rdp_packet("Cookie:      ");

$r = send_packet($p, port(8081));
is($r, '', 'spaces at packet end');

# CR is the last byte of the packet: no room for the trailing LF

$p = rdp_packet("Cookie: mstshash=angie\r");

$r = send_packet($p, port(8081));
is($r, '', 'CR at packet end');

# no CRLF at the end of the cookie

$p = rdp_packet("Cookie: mstshash=angie");

$r = send_packet($p, port(8081));
is($r, '', 'no CRLF at packet end');

SKIP: {

skip "no --with-debug", 2 unless $t->has_module('debug');

$t->stop();

my $log = $t->read_file('error.log');

my $count = () = $log =~ /bad cookie/g;
is($count, 3, 'bad cookie logged');

# the only "empty cookie" record must come from the len == 19 packet;
# the empty cookie value at len == 20 must not be reported as such
# (via $rdp_cookie an empty value is not distinguishable from
# not_found, so the boundary is pinned here)

$count = () = $log =~ /empty cookie/g;
is($count, 1, 'empty cookie logged at len 19 only');
}

###############################################################################

sub rdp_packet {
	my ($cookie, $extra) = @_;

	$extra = '' unless defined $extra;

	# TPKT header, X.224 COTP data request, cookie, trailing data

	return pack('CCn', 0x03, 0x00, 11 + length($cookie) + length($extra))
		. pack('C*', 0x27, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00)
		. $cookie . $extra;
}

sub send_packet {
	my ($bytes, $port) = @_;
	return stream('127.0.0.1:' . $port)->io($bytes);
}

###############################################################################
