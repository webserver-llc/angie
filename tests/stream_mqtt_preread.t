#!/usr/bin/perl

# (C) 2023 Web Server LLC

# Tests for stream_mqtt_preread module.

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

my $t = Test::Nginx->new()->has(qw/stream stream_return stream_mqtt_preread/)
	->plan(18)->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen 127.0.0.1:8081;
        mqtt_preread on;
        return "
            username:$mqtt_preread_username
            clientid:$mqtt_preread_clientid";
    }
}

EOF

$t->run();

###############################################################################

my $p1 = pack('CN*', 0x10, 0x3500044d, 0x51545405, 0xc6003c05);
$p1 .= pack('N*', 0x11000007, 0x08000474, 0x65737404);
$p1 .= pack('N*', 0x51515151, 0x00047575, 0x75750002);
$p1 .= pack('N*', 0x73730004, 0x75757575, 0x00087061);
$p1 .= pack('Nn', 0x7373776f, 0x7264);

my $r = send_packet($p1);
like($r, qr/username:uuuu\s+clientid:test$/m, 'basic CONNECT MQTTv5');

$r = send_packet(connect_basic(5, "foo", ""));
like($r, qr/username:\s+clientid:foo$/m, 'client_id CONNECT MQTTv5');

$r = send_packet(connect_basic(4, "foo", ""));
like($r, qr/username:\s+clientid:foo$/m, 'client_id CONNECT MQTTv3.1.1');

$r = send_packet(connect_basic(5, "", "bar"));
like($r, qr/username:bar\s+clientid:$/m, 'username CONNECT MQTTv5');

$r = send_packet(connect_basic(4, "", "bar"));
like($r, qr/username:bar\s+clientid:$/m, 'username CONNECT MQTTv3.1.1');

# Regression tests for malformed CONNECT packets: nothing outside of
# the packet defined by the Remaining Length field may be parsed.

# Remaining Length varbyte occupying several bytes: a valid packet is
# parsed as usual
$r = send_packet(connect_basic(4, 'a' x 120, ''));
like($r, qr/username:\s+clientid:a{120}$/m, 'multi-byte remaining length');

# client id is truncated within the packet, but the data that follows
# the packet could complete it
my $p2 = pack('C*', 0x10, 0x0e, 0x00, 0x04);
$p2 .= 'MQTT' . pack('C*', 0x04, 0x02, 0x00, 0x00, 0x00, 0x05);
$p2 .= 'abXYZ';

$r = send_packet($p2);
like($r, qr/username:\s+clientid:$/m, 'client id beyond packet end');

# 2-byte Remaining Length varbyte: the packet has less than 4 bytes
# after the protocol name, the trailing data completes a client id
my $p3 = pack('C*', 0x10, 0x88, 0x00, 0x00, 0x04);
$p3 .= 'MQTT' . pack('C*', 0x04, 0x02, 0x00, 0x00, 0x00, 0x02);
$p3 .= 'OK';

$r = send_packet($p3);
like($r, qr/username:\s+clientid:$/m, 'short packet, 2-byte varbyte');

# 4-byte Remaining Length varbyte: parsing must not continue past
# the end of the packet
my $p4 = pack('C*', 0x10, 0x81, 0x80, 0x80, 0x00, 0x00, 0x04);
$p4 .= 'MQTT' . pack('C*', 0x05, 0x02, 0x00);

$r = send_packet($p4);
like($r, qr/username:\s+clientid:$/m, 'short packet, 4-byte varbyte');

# properties length varbyte is expected exactly at the end of
# the packet, the trailing data completes a client id
my $p5 = pack('C*', 0x10, 0x0a, 0x00, 0x04);
$p5 .= 'MQTT' . pack('C*', 0x05, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01);
$p5 .= 'X';

$r = send_packet($p5);
like($r, qr/username:\s+clientid:$/m, 'properties varbyte at packet end');

SKIP: {

skip "no --with-debug", 8 unless $t->has_module('debug');

my @bytes = (
	pack('c', 0x00), pack('n', 0x00), pack('C', 0xff),
	pack('c', 0x03), pack('c', 0x01), pack('N', 0xffffffff)
);
my @offsets = (0, 5, 12, 8, 9, 1);

my $tmp;

for my $i (0..scalar(@offsets) - 1) {
	$tmp = $p1;
	substr($tmp, $offsets[$i], length($bytes[$i])) = $bytes[$i];
	send_packet($tmp);
}

$t->stop();

my $log = $t->read_file('error.log');

like($log, qr/not a CONNECT/, 'packet type');
like($log, qr/bad protocol name/, 'protocol name');
like($log, qr/bad protocol version/, 'protocol version');
like($log, qr/\"reserved\" flag set/, 'flags');
like($log, qr/parse remaining/, 'remaining length');
like($log, qr/parse properties length/, 'properties');
like($log, qr/failed to parse client id/, 'client id log');
like($log, qr/packet too short/, 'packet too short log');

}

###############################################################################

sub send_packet {
	my ($bytes) = @_;
	stream('127.0.0.1:' . port(8081))->io($bytes);
}

sub connect_basic {
	my ($version, $client_id, $username) = @_;
	my ($ul, $cl) = (length($username) , length($client_id));

	my ($f) = 2;
	$f |= 0x80 if $ul;

	my ($vh) = pack('nNC2n', 0x04, 0x4d515454, $version, $f, 0x00);
	$vh .= pack('c', 0x00) if $version eq 5;

	my $p = pack('n', $cl) . $client_id;
	$p .= pack('n', $ul) . $username if $ul;
	$vh .= $p;

	my $packet = pack('C', 0x10);
	$packet .= get_varbyte(length($vh)) . $vh;

	return $packet;
}

sub get_varbyte {
	my ($x) = @_;
	my ($b, $o);

	do {
		$b = $x % 128;
		$x = int($x / 128);
		$b = $b | 128 if $x > 0;
		$o .= pack('C', $b)
	} while ($x > 0);

	return $o;
}

###############################################################################
