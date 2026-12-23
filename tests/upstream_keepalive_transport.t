#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for upstream keepalive module connection cache transport handling.
#
# Cached upstream connections must not be reused by usages that speak a
# different protocol or transport over them.  All the usage kinds below
# share a single "upstream" block - and thus a single sockaddr, the keepalive
# cache key - so that their connections collide in one cache:
#
#    /h1   - HTTP/1.1 over plain TCP       (transport TCP, face h1)
#    /h1s  - HTTP/1.1 over TLS             (transport TCP, face h1s)
#    /h2   - HTTP/2 over TCP (h2c)         (transport TCP, face h2)
#    /h3   - HTTP/3 over QUIC              (transport UDP, face h3)
#    /hq   - HTTP/0.9 over QUIC (hq)       (transport UDP, face hq)
#    /doh  - DNS over TCP (DoH)            (transport TCP, face doh)
#
# Every ordered pair (A, B) of usage kinds is exercised: a request through A
# caches a connection, then a request through B must not take it, unless B
# speaks exactly the same protocol over the same transport.  Each backend
# face reports its identity in the response: the face name, the connection
# id, and the per-connection request number.  Every request asserts that:
#
#    - the response came from the expected face (no cross-protocol reuse),
#    - the connection is the one already used by this face (a kept-alive
#      connection keeps reporting growing request numbers, while a fresh one
#      reports request number 1 and a new connection id),
#    - the request number matches the number of requests made via this face.
#
# An exception is hq: an HTTP/0.9 response always closes, so hq upstream
# connections are never kept alive and every hq request uses a fresh QUIC
# connection; its requests therefore must report request number 1.

###############################################################################

use warnings;
use strict;

use Socket qw/MSG_PEEK/;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;
use Test::Nginx::DoH qw/
	dns_query dns_response read_tcp_query send_tcp_response
	doh_post doh_extract_body doh_ancount doh_rcode
/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @faces = qw/h1 h1s h2 h3 hq doh/;

my %transport = (
	h1 => 'TCP', h1s => 'TCP', h2 => 'TCP', doh => 'TCP',
	h3 => 'UDP', hq => 'UDP',
);

# face codes reported by the DNS face in its A record answer

my %facecode = (
	h1 => 1, h1s => 2, h2 => 3, h3 => 4, hq => 5, doh => 6,
);

# five assertions per request: response, transport, face, connection,
# request number; two requests per ordered pair of usage kinds

my $plan = 5 * 2 * scalar(@faces) * (@faces - 1);

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy http_v2 http_v3 doh/)
	->has(qw/upstream_keepalive rewrite socket_ssl/)
	->has_daemon('openssl')->plan($plan);

# Reserve a port to be used by both TCP and UDP backend listeners.
# The TCP listening socket is served by the multi-protocol backend daemon
# below, the UDP one is bound by the HTTP/3 backend inside nginx.  Holding
# the TCP socket keeps other tests from taking over the port.

port(8099, udp => 1);
my $sock = port(8099, socket => 1);

$t->prepare_ssl();

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream backend {
        server 127.0.0.1:%%PORT_8099_UDP%%;
        keepalive 10;
        keepalive_timeout 1h;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        # The QUIC connection idle timeout of an upstream connection is
        # derived from proxy_read_timeout, so the QUIC locations use a long
        # read timeout to keep their connections alive between requests;
        # proxy_connect_timeout bounds the QUIC handshake.

        proxy_connect_timeout 5s;

        location /h1 {
            proxy_pass http://backend;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_read_timeout 5s;
            add_header X-Transport $upstream_transport always;
        }

        location /h1s {
            proxy_pass https://backend;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_read_timeout 5s;
            add_header X-Transport $upstream_transport always;
        }

        location /h2 {
            proxy_pass http://backend;
            proxy_http_version 2;
            proxy_read_timeout 5s;
            add_header X-Transport $upstream_transport always;
        }

        location /h3 {
            proxy_pass https://backend;
            proxy_http_version 3;
            proxy_read_timeout 60s;
            add_header X-Transport $upstream_transport always;
        }

        location /hq {
            proxy_pass https://backend;
            proxy_http_version 3;
            proxy_http3_hq on;
            proxy_read_timeout 60s;
            add_header X-Transport $upstream_transport always;
        }

        location /doh {
            doh_pass backend;
            doh_transport tcp;
            doh_connect_timeout 5s;
            doh_read_timeout 5s;
            add_header X-Transport $upstream_transport always;
        }
    }

    # HTTP/3 (and HTTP/0.9 over QUIC) backend; the body reports the
    # negotiated protocol (h3 or hq), the QUIC connection id and the
    # per-connection request number

    server {
        ssl_certificate_key localhost.key;
        ssl_certificate localhost.crt;

        listen       127.0.0.1:%%PORT_8099_UDP%% quic;
        server_name  localhost;

        http3_hq on;

        location / {
            return 200 "face=$http3 conn=$quic_connection req=$connection_requests";
        }
    }
}

EOF

$t->run_daemon(\&tcp_daemon, $sock, $t->testdir());

$t->run();

###############################################################################

my %req;
my %conn;

for my $a (@faces) {
	for my $b (@faces) {
		next if $a eq $b;

		# the cache keeps the connection of A just closed at the head of
		# its queue, so a request through B follows the sharpest lookup

		probe($a);
		probe($b);
	}
}

###############################################################################

sub probe {
	my ($face) = @_;

	my $n = ++$req{$face};
	my $name = "$face/$n";

	my $r = '';
	my $body;
	my ($seen_face, $seen_conn, $seen_req);

	if ($face eq 'doh') {
		$r = doh_post('/doh', dns_query('example.com', 1)) // '';
		$body = doh_extract_body($r) if $r ne '';
	} else {
		$r = http_get("/$face") // '';
		($seen_face, $seen_conn, $seen_req) =
			$r =~ m/face=(\S+) conn=(\S+) req=(\d+)/;
	}

	if ($face eq 'doh') {
		ok(defined $body && length($body) >= 4
			&& doh_rcode($body) == 0 && doh_ancount($body) == 1,
			"$name: ok");

	} elsif ($face eq 'hq') {
		# HTTP/0.9 over QUIC: the response is the raw body
		like($r, qr/^face=hq /, "$name: ok");

	} else {
		like($r, qr/200 OK/, "$name: ok");
	}

	if ($face eq 'hq') {
		# HTTP/0.9 responses carry no headers at all
		unlike($r, qr/^HTTP\//m, "$name: transport");

	} else {
		like($r, qr/^X-Transport: @{[ $transport{$face} ]}\r?$/mi,
			"$name: transport");
	}

	if ($face eq 'doh') {
		# the DNS answer record encodes the face code, the connection
		# id and the request number in its A record address

		my @octets = defined $body && length($body) >= 4
			? unpack('C4', substr($body, -4)) : ();

		$seen_face = $octets[1];
		$seen_conn = $octets[2];
		$seen_req = $octets[3];

		is($seen_face, $facecode{$face}, "$name: face");

	} else {
		is($seen_face, $face, "$name: face");
	}

	if ($face eq 'hq') {
		# hq upstream connections are never kept alive (an HTTP/0.9
		# response always closes), so every request uses a fresh QUIC
		# connection reporting request number 1

		ok(defined $seen_conn, "$name: connection");
		is($seen_req, 1, "$name: request number");
		return;
	}

	if (!defined $conn{$face}) {
		$conn{$face} = $seen_conn if defined $seen_conn;
		ok(defined $seen_conn, "$name: connection");
	} else {
		is($seen_conn, $conn{$face}, "$name: connection");
	}

	is($seen_req, $n, "$name: request number");
}

###############################################################################

# The TCP backend speaks four protocols over the same listening socket, the
# face is selected by sniffing the first bytes of the connection: the HTTP/2
# preface selects the HTTP/2 face, a TLS handshake record selects the TLS
# face, an ASCII request line selects the plain HTTP/1.1 face, and anything
# else (e.g. a QUIC handshake sent over a TCP connection by a client
# confusing transports) selects the DNS face.
#
# Connections are served by forked children, as up to four of them are kept
# alive by the cache at the same time.  Garbage never closes a connection:
# it is either skipped (HTTP/1.1) or the connection is held open without
# further reads until EOF, so that a client speaking the wrong protocol gets
# a bounded timeout rather than an endless read loop on EOF.

sub tcp_daemon {
	my ($server, $testdir) = @_;

	$SIG{PIPE} = 'IGNORE';
	$SIG{CHLD} = 'IGNORE';

	my $ccount = 0;

	while (my $client = $server->accept()) {
		Test::Nginx::log_core('||',
			"connection from " . $client->peerhost());

		$ccount++;

		my $pid = fork();
		die "Can't fork: $!\n" unless defined $pid;

		if ($pid == 0) {
			close($server);
			serve_conn($client, $ccount, $testdir);
			exit 0;
		}

		$client->close();
	}
}

sub serve_conn {
	my ($client, $cid, $testdir) = @_;

	$client->autoflush(1);

	# sniff the first bytes of the connection without consuming them

	my $head = '';
	for (1 .. 20) {
		recv($client, $head, 8, MSG_PEEK);
		last if length($head) >= 4 or length($head) == 0;

		# give the rest of the first request a chance to arrive

		vec(my $rin = '', fileno($client), 1) = 1;
		last unless select($rin, undef, undef, 0.05);
	}

	if ($head =~ m/^PRI /) {
		h2_face($client, $cid);

	} elsif ($head =~ m/^\x16/) {
		tls_face($client, $cid, $testdir);

	} elsif ($head =~ m/^[A-Z]+ /) {
		h1_face($client, $cid, 'h1');

	} else {
		dns_face($client, $cid);
	}

	$client->close();
}

sub h1_face {
	my ($client, $cid, $face) = @_;

	my $rcount = 0;

	while (1) {
		# getline() rather than readline: it works through the TLS
		# layer as well

		my $line = $client->getline();
		last unless defined $line;

		# request line; ignore anything unexpected but keep the
		# connection open, so that a client sending garbage (e.g. a
		# QUIC handshake over a TCP connection) gets a timeout rather
		# than an endless read loop on EOF

		next unless $line =~ m/^\S+ \S+ HTTP\/1\.[01]\r?\n$/;

		# request headers

		while ($line = $client->getline()) {
			last unless $line =~ m/\S/;
		}

		$rcount++;

		my $body = "face=$face conn=$cid req=$rcount";
		my $len = length($body);

		print $client join("\r\n",
			"HTTP/1.1 200 OK",
			"Content-Type: text/html",
			"Content-Length: $len",
			"X-Backend-Face: $face",
			"X-Backend-Conn: $cid",
			"X-Backend-Req: $rcount",
			"", $body
		);
	}

	hold($client);
}

sub tls_face {
	my ($client, $cid, $testdir) = @_;

	IO::Socket::SSL->start_SSL($client,
		SSL_server => 1,
		SSL_cert_file => "$testdir/localhost.crt",
		SSL_key_file => "$testdir/localhost.key",
	) or do {
		# not a TLS handshake after all; hold the connection open
		hold($client);
		return;
	};

	h1_face($client, $cid, 'h1s');
}

sub h2_face {
	my ($client, $cid) = @_;

	my $rcount = 0;

	# connection preface

	$client->sysread(my $buf, 24) == 24 or do {
		hold($client);
		return;
	};

	my $c = Test::Nginx::HTTP2->new(1, socket => $client, pure => 1,
		preface => "") or do {
		hold($client);
		return;
	};

	$c->h2_settings(0);
	$c->h2_settings(1);

	while (1) {
		# this is a keepalive server: requests on one connection may
		# be spaced far apart, so wait for them essentially forever

		my $frames = eval { $c->read(all => [{ fin => 4 }],
			wait => 3600) };
		unless ($frames && @$frames) {
			hold($client);
			return;
		}

		my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
		unless ($frame) {
			hold($client);
			return;
		}

		my $sid = $frame->{sid};
		my $method = $frame->{headers}{':method'};
		my $more = 1 if $method ne 'HEAD';

		$rcount++;

		my $body = "face=h2 conn=$cid req=$rcount";

		$c->new_stream({
			body_more => $more, headers => [
				{ name => ':status', value => '200' },
				{ name => 'x-backend-face',
					value => 'h2', mode => 2 },
				{ name => 'x-backend-conn',
					value => "$cid", mode => 2 },
				{ name => 'x-backend-req',
					value => "$rcount", mode => 2 },
				{ name => 'content-length', value => length($body) },
			]}, $sid);

		$c->h2_body($body) if $more;
	}

	hold($client);
}

sub dns_face {
	my ($client, $cid) = @_;

	my $rcount = 0;

	while (1) {
		my $query = read_tcp_query($client);
		last unless defined $query;

		$rcount++;

		# the answer record address encodes the face code, the
		# connection id and the request number

		my $resp = eval { dns_response($query,
			join('.', 10, 6, $cid & 255, $rcount & 255), 300) };
		unless ($resp) {
			hold($client);
			return;
		}

		send_tcp_response($client, $resp);
	}

	hold($client);
}

sub hold {
	my ($client) = @_;

	# keep the connection open and drop whatever arrives, so that a
	# client speaking the wrong protocol gets a bounded timeout rather
	# than an endless read loop on EOF; raw sysread() operates on the
	# socket descriptor and thus works even when the TLS layer is broken;
	# the loop ends when the peer closes the connection

	while (1) {
		last unless sysread($client, my $trash, 4096);
	}
}

###############################################################################
