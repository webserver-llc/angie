#!/usr/bin/perl

# (C) 2026 Web Server LLC
# Tests for QUIC frame permissions (RFC 9000, 12.4).

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 cryptx/)
		->has_daemon('openssl')->plan(12)
		->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / { }
    }
}

EOF

$t->prepare_ssl();

$t->write_file('index.html', 'SEE-THIS');

$t->run();

###############################################################################

# an allowed frame in an Initial packet does not break the handshake

my $s = Test::Nginx::HTTP3->new(8980, probe => 1);
$s->{socket}->syswrite($s->encrypt_aead("\x01", 0));
$s->handshake();

my $sid = $s->new_stream();
my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
is($frame->{headers}->{':status'}, 200, 'ping in initial');

# frames not allowed in Initial packets (RFC 9000, 12.4, Table 3)
# are rejected with PROTOCOL_VIOLATION (0x0a)

foreach my $case (
	["\x08", 'STREAM'],
	["\x04", 'RESET_STREAM'],
	["\x07", 'NEW_TOKEN'],
	["\x1e", 'HANDSHAKE_DONE']
) {
	$s = Test::Nginx::HTTP3->new(8980, probe => 1);
	$s->{socket}->syswrite($s->encrypt_aead($case->[0], 0));
	$frames = $s->read(all => [{ type => 'CONNECTION_CLOSE' }]);

	($frame) = grep { $_->{type} eq "CONNECTION_CLOSE" } @$frames;
	is($frame->{error}, 10, "$case->[1] in initial");
}

# server-only frames sent by the client in 1-RTT packets

foreach my $case (
	["\x1e", 'HANDSHAKE_DONE'],
	["\x07", 'NEW_TOKEN']
) {
	$s = Test::Nginx::HTTP3->new(8980);
	$s->{socket}->syswrite($s->encrypt_aead($case->[0], 3));
	$frames = $s->read(all => [{ type => 'CONNECTION_CLOSE' }]);

	($frame) = grep { $_->{type} eq "CONNECTION_CLOSE" } @$frames;
	is($frame->{error}, 10, "$case->[1] in 1-rtt from client");
}

$t->stop();

my $log = $t->grep_file('error.log', '[info]');
like($log, qr/quic frame type 0x8 is not allowed/, 'STREAM logged');
like($log, qr/quic frame type 0x4 is not allowed/, 'RESET_STREAM logged');
like($log, qr/quic frame type 0x7 is not allowed/, 'NEW_TOKEN logged');
like($log, qr/quic frame type 0x1e is not allowed/, 'HANDSHAKE_DONE logged');
unlike($log, qr/quic frame type 0x1 is not allowed/, 'ping allowed');

###############################################################################
