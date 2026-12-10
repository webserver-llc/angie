#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HTTP/2, reusable connections.
#
# A connection that enters ngx_http_v2_lingering_close() while it is still
# in the reusable connections queue can get stuck there: when the connection
# send buffer is full, the "close notify" alert cannot be sent and
# ngx_ssl_shutdown() returns NGX_AGAIN.  Such a connection is then stolen by
# ngx_drain_connections() over and over again, since it is never removed from
# the queue, which prevents other idle connections from being closed and
# leaks worker connection slots.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::SSL;

use Socket qw/ sockaddr_in inet_aton /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v2 socket_ssl_alpn/)
	->has_daemon('openssl')->plan(2)
	->skip_api_check()
	->skip_errors_check('alert', 'worker_connections are not enough')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
    worker_connections 384;
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:8443 ssl sndbuf=1k;
        http2 on;
        server_name  localhost;

        location / {
            root %%TESTDIR%%;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            root %%TESTDIR%%;
        }
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

foreach my $name ('localhost') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

# Body sizes of the h2 responses.  The clients never read, so the responses
# fill the connection send buffer (sndbuf=1k on the listening socket and a
# small SO_RCVBUF on the client).  For a narrow range of body sizes the
# GOAWAY frame sent on close still fits into the send buffer, while the
# following "close notify" alert cannot be sent; this is exactly the state
# in which ngx_ssl_shutdown() returns NGX_AGAIN.  The position of that range
# depends on kernel socket buffer accounting (the effective send buffer is
# 4608 bytes on Linux with sndbuf=1k, 2048 bytes on FreeBSD), hence the wide
# range with a small step.

my @sizes;

for (my $b = 1800; $b <= 5400; $b += 12) {
	push @sizes, $b;
}

foreach my $sz (@sizes) {
	$t->write_file('b' . $sz, 'x' x $sz);
}

$t->write_file('index.html', '');

$t->run();

###############################################################################

# HTTP/2 connections with responses filling the connection send buffer;
# the sockets are never read from to keep the buffer full

my @sockets;

foreach my $sz (@sizes) {
	my $sock = IO::Socket::INET->new(Proto => 'tcp')
		or die "socket: $!\n";

	setsockopt($sock, Socket::SOL_SOCKET, Socket::SO_RCVBUF, pack('l', 2048));

	connect($sock, sockaddr_in(port(8443), inet_aton('127.0.0.1')))
		or die "connect: $!\n";

	IO::Socket::SSL->start_SSL($sock,
		SSL_version => 'SSLv23',
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_alpn_protocols => ['h2'])
		or die "SSL: $IO::Socket::SSL::SSL_ERROR\n";

	# pure: the connection is not read from to keep the buffer full

	my $s = Test::Nginx::HTTP2->new(undef, socket => $sock, pure => 1);
	$s->new_stream({ path => "/b$sz" });

	push @sockets, $sock;
}

# Self-check: at least one response must really be served over TLS before
# the drain is driven.  If the h2 exchange silently fails (ALPN, preface,
# ...), no candidate gets its response buffered, none ever gets stuck in
# ngx_ssl_shutdown(), and both subtests would stay green without
# exercising the fix.  A GOAWAY frame alone is not a response: look for a
# HEADERS (0x01) or DATA (0x00) frame among the received bytes.

my $served = 0;
my $scanned = 0;
my $sel = IO::Select->new(@sockets);

SOCKET: foreach my $sock ($sel->can_read(10)) {
	my $buf = '';
	my $one = IO::Select->new($sock);

	foreach (1 .. 4) {
		last unless $one->can_read(1);

		my $n = $sock->sysread($buf, 8192, length($buf));
		last unless $n;

		my $p = $buf;

		while (length($p) >= 9) {
			my $len = unpack('N', "\0" . substr($p, 0, 3));
			my $type = unpack('C', substr($p, 3, 1));

			if ($type == 0x01 || $type == 0x00) {
				$served = 1;
				last SOCKET;
			}

			substr($p, 0, $len + 9, '');
		}
	}

	last if ++$scanned >= 16;
}

die "no candidate response was served over TLS\n" unless $served;

# Idle HTTP/1.1 keepalive connections, expected to be closed by
# ngx_drain_connections(); created last to be the youngest reusable
# connections, so that the drain reaches them only after all candidates.

my @fodder;

foreach (1 .. 8) {
	my $s = http(<<EOF, start => 1);
GET / HTTP/1.1
Host: localhost

EOF

	read_keepalive($s);
	read_keepalive(http(<<EOF, socket => $s, start => 1));
GET / HTTP/1.1
Host: localhost

EOF

	push @fodder, $s;
}

my @pressure;

###############################################################################

$t->run_tests({
	'idle connections are closed' => sub {
		my ($t, $params) = @_;

		my $closed = drain_connections(\@fodder);

		is($closed, scalar @fodder,
			'all idle keepalive connections are closed');
	},

	'new connections are accepted' => sub {
		my ($t, $params) = @_;

		drain_connections(\@fodder);

		my $r = eval { http_get('/') } // '';
		like($r, qr/200 OK/, 'new connection is served');
	},
});

###############################################################################

# Release the client sockets to let the worker terminate promptly.

close $_ foreach (@pressure, @fodder, @sockets);

$t->stop();

###############################################################################

# Connect to nginx to trigger accept and ngx_get_connection() and thus
# ngx_drain_connections(), which reclaims idle keepalive connections.
# Returns the number of the given sockets closed by the server.

sub drain_connections {
	my ($socks) = @_;

	my $sel = IO::Select->new(@$socks);
	my $closed = 0;

	foreach (1 .. 400) {
		my $s = IO::Socket::INET->new(Proto => 'tcp',
			PeerAddr => '127.0.0.1:' . port(8080));

		push @pressure, $s if $s;

		foreach my $sock ($sel->can_read(0.005)) {
			my $n = sysread($sock, my $buf, 1);

			if (!$n) {
				$sel->remove($sock);
				$closed++;
			}
		}

		last if !$sel->count;
	}

	return $closed;
}

sub read_keepalive {
	my ($s) = @_;
	my $data = '';

	while (IO::Select->new($s)->can_read(3)) {
		sysread($s, my $buffer, 4096) or last;
		$data .= $buffer;
		last if $data =~ /^\x0d\x0a/ms;
	}

	return $data;
}

###############################################################################
