#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for QUIC Retry handling on the client side.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use IO::Select;
use IO::Socket::INET;
use Socket qw(SOL_SOCKET SO_SNDBUF SO_RCVBUF);

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy http_v3 cryptx rewrite/);

eval { require Crypt::AuthEnc::GCM; };
plan(skip_all => 'Crypt::AuthEnc::GCM not installed') if $@;

eval { require Crypt::PRNG; };
plan(skip_all => 'Crypt::PRNG not installed') if $@;

$t->plan(10);
$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        proxy_connect_timeout  2s;

        location / {
            proxy_pass  https://127.0.0.1:%%PORT_8999_UDP%%/;
            proxy_http_version  3;

            # allow receiving a Retry packet with a huge token, some
            # platforms (e.g. FreeBSD with its net.inet.udp.recvspace
            # of 42160) silently drop larger datagrams; the huge token
            # case is skipped where such datagrams cannot be passed

            proxy_socket_rcvbuf  128k;
        }

        location /t {
            return 200 "ok\n";
        }
    }
}

EOF

$t->run();

###############################################################################

# a Retry token of the maximum accepted size is echoed back in the
# Token field of the next Initial packet, which is padded to the
# minimum datagram size

my $token = pack("C*", map { ($_ * 7 + 1) % 256 } (0 .. 127));

my ($retry_error, $r, @pkts) = retry_request($token);

SKIP: {
	skip $retry_error, 3 if $retry_error;

	my $p = $pkts[0] || {};

	is($p->{token}, $token, 'retry token echoed');
	is($p->{size}, 1200, 'initial datagram size');
	like($r, qr/HTTP\/1.. 504/, 'connect timeout');
}

# a bigger token is rejected and the Retry packet is discarded

($retry_error, $r, @pkts) = retry_request("\xab" x 129);

SKIP: {
	skip $retry_error, 3 if $retry_error;

	is(scalar @pkts, 0, 'oversized token not echoed');
	like($r, qr/HTTP\/1.. 502/, 'connect failed');

	$t->stop();

	ok($t->find_in_file('error.log', qr/retry token is too big: 129\b/),
		'oversized token rejected');

	$t->run();
}

# a huge token is rejected as well, provided the system is able to
# pass UDP datagrams of the maximum size used by the test at all

SKIP: {
	my $skip = huge_unavailable();

	# the case also needs the client to have enlarged its receive
	# buffer, see setsockopt(SO_RCVBUF) in ngx_event_connect.c

	if (!$skip) {
		$t->stop();

		$skip = "the client is unable to enlarge its socket buffers"
			if $t->find_in_file('error.log',
				qr/setsockopt\(SO_RCVBUF, 131072\) failed/);

		$t->run();
	}

	skip $skip, 4 if $skip;

	($retry_error, $r, @pkts) = retry_request("\xcd" x 65000);

	skip $retry_error, 4 if $retry_error;

	is(scalar @pkts, 0, 'huge token not echoed');
	like($r, qr/HTTP\/1.. 502/, 'connect failed');

	$t->stop();

	ok($t->find_in_file('error.log', qr/retry token is too big: 65000\b/),
		'huge token rejected');

	$t->run();

	# the server survives a huge token

	like(http_get('/t'), qr/200 OK/, 'alive');
}

###############################################################################

sub retry_request {
	my ($token) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'udp',
		LocalAddr => '127.0.0.1:' . port(8999, udp => 1),
		Reuse => 1
	) or return "can't create listening socket: $!";

	# allow sending a Retry packet with a huge token, some platforms
	# (e.g. FreeBSD with its net.inet.udp.maxdgram of 9216) fail
	# larger sends with EMSGSIZE; the affected cases are skipped if
	# the datagram cannot be sent

	$server->setsockopt(SOL_SOCKET, SO_SNDBUF, pack("i", 128 * 1024));

	my $s = http(<<EOF, start => 1);
GET / HTTP/1.1
Host: localhost
Connection: close

EOF

	my ($retry_error, @pkts) = quic_retry($server, $token);

	my $r = http('', socket => $s);

	close $server;

	return $retry_error, $r, @pkts;
}

# Minimal QUIC server that responds to an Initial packet with a Retry
# packet carrying the given token, and records the token echoed back
# in subsequent Initial packets.

sub quic_retry {
	my ($s, $token) = @_;

	my @pkts;
	my %retried;

	# Receive the client's Initial packet and respond with a Retry
	# packet, RFC 9000, 17.2.5.  A datagram of a connection closed
	# by a previous case may arrive here as well: the packet with
	# CONNECTION_CLOSE is sent asynchronously (see
	# ngx_quic_finalize_connection() in ngx_event_quic.c) and may be
	# received after this socket is bound.  A Retry packet is thus
	# sent in response to each new connection attempt, which is an
	# Initial packet without a token, and only the token echoed back
	# by the connection under test is recorded.

	while (IO::Select->new($s)->can_read(%retried ? 2 : 5)) {
		my $peer = $s->recv(my $buf, 65535);

		next unless defined $buf && length $buf;

		# a long header Initial packet, RFC 9000, 17.2

		next unless (ord(substr($buf, 0, 1)) & 0xf0) == 0xc0;

		my ($odcid, $scid, $off) = parse_long($buf);

		next unless defined $scid;

		my ($len, $int) = get_int($buf, $off);

		next unless $int;
		next unless $off + $int + $len <= length $buf;

		if ($len) {

			# an Initial packet with a token is sent in response
			# to a Retry packet; record the token echoed back by
			# the connection under test, tokens of other
			# connections are ignored

			next unless $retried{$peer};
			next unless substr($buf, $off + $int, $len) eq $token;

			push @pkts, {
				token => substr($buf, $off + $int, $len),
				size => length $buf,
			};

			last;
		}

		# an Initial packet without a token starts a new connection,
		# send at most one Retry packet per connection

		next if $retried{$peer}++;

		my $version = unpack("N", substr($buf, 1, 4));

		my $rscid = Crypt::PRNG::random_bytes(8);

		my $retry = pack("CNC", 0xf0, $version, length($scid)) . $scid
			. pack("C", length($rscid)) . $rscid . $token;

		# add the integrity tag, RFC 9001, 5.8

		my $pseudo = pack("C", length($odcid)) . $odcid . $retry;

		my $key = "\xbe\x0c\x69\x0b\x9f\x66\x57\x5a"
			. "\x1d\x76\x6b\x54\xe3\x68\xc8\x4e";
		my $nonce = "\x46\x15\x99\xd3\x5d\x63\x2b\xf2\x23\x98\x25\xbb";

		my (undef, $tag) = Crypt::AuthEnc::GCM::gcm_encrypt_authenticate('AES',
			$key, $nonce, $pseudo, '');

		my $pkt = $retry . $tag;

		my $sent = $s->send($pkt, 0, $peer);

		unless (defined $sent && $sent == length($pkt)) {
			return "can't send a Retry packet: $!", @pkts;
		}
	}

	return "no Initial packet received", @pkts unless %retried;

	return undef, @pkts;
}

# check that the system is able to pass UDP datagrams of the maximum
# size used by the test with the socket buffers of 128k set above and
# below; some platforms (e.g. FreeBSD with its net.inet.udp.maxdgram
# of 9216 and net.inet.udp.recvspace of 42160) fail such sends with
# EMSGSIZE or silently drop such datagrams on receive, and the huge
# token case is skipped there; return an empty string if the system
# is ready, or the reason why it is not

sub huge_unavailable {
	my $size = 65051;    # 65000 bytes token plus a Retry packet

	my $to = IO::Socket::INET->new(
		Proto => 'udp',
		LocalAddr => '127.0.0.1:0'
	)
		or return "can't create a probe socket: $!";

	my $from = IO::Socket::INET->new(
		Proto => 'udp',
		PeerAddr => '127.0.0.1:' . $to->sockport()
	)
		or return "can't create a probe socket: $!";

	$from->setsockopt(SOL_SOCKET, SO_SNDBUF, pack("i", 128 * 1024))
		or return "can't set SO_SNDBUF: $!";

	$to->setsockopt(SOL_SOCKET, SO_RCVBUF, pack("i", 128 * 1024))
		or return "can't set SO_RCVBUF: $!";

	my $buf = "x" x $size;

	my $sent = $from->send($buf);
	return "can't send a huge datagram: $!"
		unless defined $sent && $sent == $size;

	return "huge datagrams are dropped on receive"
		unless IO::Select->new($to)->can_read(3);

	my $got;
	$to->recv($got, 65535);

	return "huge datagram is truncated: got " . length($got)
		unless length($got) == $size;

	return '';
}

# parse a long header packet, return dcid, scid,
# and the offset of the Token Length field

sub parse_long {
	my ($buf) = @_;

	my $off = 5;

	return () if length($buf) < 7;

	my $dlen = unpack("C", substr($buf, $off, 1));
	$off++;
	return () if $off + $dlen + 1 > length($buf);
	my $dcid = substr($buf, $off, $dlen);
	$off += $dlen;

	my $slen = unpack("C", substr($buf, $off, 1));
	$off++;
	return () if $off + $slen > length($buf);
	my $scid = substr($buf, $off, $slen);
	$off += $slen;

	return $dcid, $scid, $off;
}

# parse a variable-length integer,
# return its value and length, RFC 9000, 16

sub get_int {
	my ($buf, $off) = @_;

	return 0, 0 if $off + 1 > length($buf);

	my $val = unpack("C", substr($buf, $off, 1));
	my $len = 1 << ($val >> 6);
	$val &= 0x3f;

	for my $i (1 .. $len - 1) {
		return 0, 0 if $off + $i + 1 > length($buf);
		$val = ($val << 8) | unpack("C", substr($buf, $off + $i, 1));
	}

	return $val, $len;
}

###############################################################################
