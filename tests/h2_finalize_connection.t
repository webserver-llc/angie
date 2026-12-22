#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HTTP/2 connection finalization and output queue handling.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 sndbuf=4k;
        server_name  localhost;

        http2 on;

        location /big.html {
            alias %%TESTDIR%%/big.html;
        }

        location /hold {
            proxy_pass http://127.0.0.1:8081;
            proxy_ignore_client_abort on;
            proxy_read_timeout 30s;
        }

        location /p {
            proxy_pass http://127.0.0.1:8081;
            proxy_request_buffering off;
            proxy_ignore_client_abort on;
            proxy_read_timeout 30s;
            proxy_buffers 64 8k;
        }

        location /hints {
            proxy_pass http://127.0.0.1:8081;
            early_hints 1;
        }

        location /hints-d {
            proxy_pass http://127.0.0.1:8081;
            proxy_request_buffering off;
            proxy_ignore_client_abort on;
            proxy_read_timeout 30s;
            client_body_timeout 1s;
            early_hints 1;
            post_action @delay;
        }

        location @delay {
            auth_basic "closed";
            auth_basic_user_file %%TESTDIR%%/htpasswd;
            auth_delay 30s;
        }
    }
}

EOF

$t->write_file('big.html', 'x' x 1048576);
$t->write_file('t.html', 'SEE-THIS');
$t->write_file('htpasswd', "testuser:{PLAIN}testpass" . CRLF);

$t->run_daemon(\&http_hold_daemon);
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

my %test_cases = (
	'finalize waiting stream'	=> \&finalize_waiting_stream,
	'finalize queued frames'	=> \&finalize_queued_frames,
	'finalize partial body'		=> \&finalize_partial_body,
	'finalize send error'		=> \&finalize_send_error,
	'finalize relay error'		=> \&finalize_relay_error,
	'finalize preread preface'	=> \&finalize_preread_preface,
	'finalize early hints'		=> \&finalize_early_hints,
	'finalize delayed writer'	=> \&finalize_delayed_writer,
);

$t->plan(scalar keys %test_cases);
$t->run_tests(\%test_cases);

###############################################################################
# A stream waiting for the connection flow-control window is freed together
# with the connection: it must not be left linked in the connection waiting
# queue after the stream is freed.

sub finalize_waiting_stream {
	my ($self) = @_;

	my $s = Test::Nginx::HTTP2->new();
	$s->h2_settings(0, 0x4 => 2**30);

	my $sid1 = $s->new_stream({ path => '/big.html?w' });

	# consume the connection flow-control window without updating it,
	# the stream is left waiting in the connection waiting queue

	$s->read(all => [{ sid => $sid1, length => 65535 }]);

	my $sid2 = $s->new_stream({ path => '/hold' });
	$s->read(all => [{ sid => $sid2, type => 'HEADERS' }]);

	# a connection error finalizes the connection with active streams

	$s->h2_window(0);
	$s->read(all => [{ type => 'GOAWAY' }]);

	# the finalization must unlink the waiting stream from the
	# connection waiting queue before the stream is freed: a valid
	# window update received on the errored connection walks the
	# waiting queue to wake waiting streams

	$s->h2_window(2**20);

	# release the held response; its completion proves that the
	# worker has processed the window update above

	my $r = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8081),
	);
	print $r 'GET /release HTTP/1.1' . CRLF . 'Host: localhost' . CRLF . CRLF;
	close $r;

	ok(waitforlog($self, qr{/big\.html\?w HTTP/2\.0" \d\d\d }),
		'waiting stream finalized');
	ok(waitforlog($self, qr{/hold HTTP/2\.0" \d\d\d }),
		'held stream finalized');
}

###############################################################################
# A stream with frames in the output queue must be terminated on connection
# finalization even if its write event handler only re-arms itself.

sub finalize_queued_frames {
	my ($self) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8080), socket => blocked_socket());
	$s->h2_settings(0, 0x4 => 2**30);
	$s->h2_window(2**22);

	# the response is large and the receive buffer is small, most of
	# the response frames are left queued in the output queue

	my $sid = $s->new_stream({ path => '/big.html?q' });

	# the connection error arrives while the frames are still queued

	$s->h2_window(0);

	ok(waitforlog($self, qr{/big\.html\?q HTTP/2\.0" \d\d\d }),
		'queued stream finalized');
}

###############################################################################
# A stream reading the request body with a queued response must be
# terminated on connection finalization.

sub finalize_partial_body {
	my ($self) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8080), socket => blocked_socket());

	# the request body is sent incompletely, the response is sent early

	my $sid = $s->new_stream({
		path => '/p?partial',
		method => 'POST',
		body_more => 1
	});

	# wait for the response to start, frames are queued in the output
	# queue due to the small receive buffer

	$s->read(all => [{ sid => $sid, type => 'DATA' }]);

	# the connection error arrives while the frames are still queued

	$s->h2_window(0);

	ok(waitforlog($self, qr{/p\?partial HTTP/2\.0" \d\d\d }),
		'partial body stream finalized');
}

###############################################################################
# Output queue errors must not corrupt the queued frames chain.

sub finalize_send_error {
	my ($self) = @_;

	my $sock = blocked_socket();
	my $s = Test::Nginx::HTTP2->new(port(8080), socket => $sock);

	# request a response and wait until it starts: this proves that the
	# request has been delivered and processed before the connection is
	# destroyed, and that the response frames are pushed to the socket

	my $pos = logpos($self);

	my $sid = $s->new_stream({ path => '/big.html?s' });

	my $sel = IO::Select->new($sock);
	$sel->can_read(5);

	# drain the received data and close the connection at once: the
	# response frames left in the output queue are pushed to the closed
	# connection, and the send hits an error in the middle of the output
	# queue processing

	while ($sel->can_read(0)) {
		last unless $sock->sysread(my $data, 65536);
	}

	close $sock;

	ok(waitforlog($self, qr{/big\.html\?s HTTP/2\.0" \d\d\d }),
		'stream finalized');

	my $log = logtail($self, $pos);

	SKIP: {
		skip 'no send error', 1 unless $log
			=~ /writev\(\) failed|kevent\(\) reported about an closed/;

		# the frames popped from the output queue on the send error
		# must be put back into it: otherwise the stream cleanup
		# cannot find them all, the stream close is deferred to the
		# connection finalization and the stream is still alive when
		# the client EOF is read

		unlike($log,
			qr/client prematurely closed connection while processing HTTP\/2/,
			'stream closed at once');
	}

	SKIP: {
		skip 'no debug', 1 unless $self->has_module('debug');

		unlike($log, qr/http2 retry close stream handler/,
			'stream close not deferred');
	}
}

###############################################################################
# A send error hit while the response is relayed from upstream in a request
# context: the error tail of the output queue posts the connection write
# event, and its handler must finalize the errored connection.

sub finalize_relay_error {
	my ($self) = @_;

	my $sock = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080))
		or die "Can't connect client socket: $!";

	my $s = Test::Nginx::HTTP2->new(port(8080), socket => $sock);

	my $pos = logpos($self);

	my $sid = $s->new_stream({ path => '/p?relay' });

	# wait until the response starts to be relayed from upstream

	my $sel = IO::Select->new($sock);
	$sel->can_read(5);

	# close the connection while the response is still being relayed

	close $sock;

	ok(waitforlog($self, qr{/p\?relay HTTP/2\.0" \d\d\d }),
		'relay stream finalized');

	SKIP: {
		skip 'no debug', 1 unless $self->has_module('debug');
		unlike(logtail($self, $pos), qr/http2 retry close stream handler/,
			'stream close not deferred');
	}
}

###############################################################################
# The connection preface processed from the preread buffer must not break
# stream and connection handling.

sub finalize_preread_preface {
	my ($self) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8080), pure => 1, preface => '');

	# send the connection preface, settings and the request in one flight

	$s->start_chain();
	$s->raw_write('PRI * HTTP/2.0' . CRLF . CRLF . 'SM' . CRLF . CRLF);
	$s->raw_write(pack("x2C2x5", 0, 0x4, 0));
	my $sid = $s->new_stream({ path => '/t.html' });
	$s->send_chain();

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	is($frame->{headers}{':status'}, 200, 'preread request');
}

###############################################################################
# Early hints response frames queued on a blocked socket must not break
# connection finalization.

sub finalize_early_hints {
	my ($self) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8080), socket => blocked_socket());
	$s->h2_settings(0, 0x4 => 2**30);

	my $sid = $s->new_stream({ path => '/hints?h' });

	# the early hints response is sent before the main response

	my $frames = $s->read(all => [{ sid => $sid, type => 'HEADERS' }]);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;

	is($frame->{headers}{':status'}, 103, 'early hints status');

	# the connection error arrives while frames are queued

	$s->h2_window(0);

	ok(waitforlog($self, qr{/hints\?h HTTP/2\.0" \d\d\d }),
		'early hints stream finalized');
}

###############################################################################
# A stream with queued frames whose write event handler only re-arms itself
# (auth_delay) must be terminated when the connection is finalized.

###############################################################################
# a request with queued frames left in the auth_delay state by post_action
# must be terminated when the connection is finalized

sub finalize_delayed_writer {
	my ($self) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8080), socket => blocked_socket());
	$s->h2_settings(0, 0x4 => 2**30);

	# fill the output queue with the response of another stream

	my $sid1 = $s->new_stream({ path => '/big.html?d' });
	$s->read(all => [{ sid => $sid1, type => 'DATA' }]);

	# the request body is not sent completely, so the request is still
	# being read from the client; the upstream replies with early hints
	# whose frame stays queued on the blocked socket

	my $sid = $s->new_stream({
		path => '/hints-d?d', method => 'POST',
		body => 'x', body_more => 1,
	});

	SKIP: {
		skip 'no debug', 1 unless $self->has_module('debug');

		ok(waitforlog_file($self, 'error.log',
			qr{http2 output header: "link: </delayed\.css>}),
			'early hints queued');
	}

	# the request body times out, the request is finalized with an error
	# and post_action redirects it into a location with auth_delay: the
	# write event handler becomes ngx_http_core_auth_delay_handler which
	# only re-arms itself, the request stays alive with queued frames

	ok(waitforlog_file($self, 'error.log', qr/delaying unauthorized request/),
		'request delayed');

	# the connection error must terminate the delayed request

	$s->h2_window(0);

	ok(waitforlog($self, qr{/hints-d\?d HTTP/2\.0" \d+ }),
		'delayed stream terminated');
}

###############################################################################
sub blocked_socket {
	my $s = IO::Socket::INET->new(Proto => 'tcp')
		or die "Can't create client socket: $!";

	setsockopt($s, Socket::SOL_SOCKET(), Socket::SO_RCVBUF(), pack('i', 2048));

	connect($s, Socket::sockaddr_in(port(8080), Socket::inet_aton('127.0.0.1')))
		or die "Can't connect client socket: $!";

	return $s;
}

sub waitforlog {
	my ($self, $regex) = @_;

	return waitforlog_file($self, 'access.log', $regex);
}

sub waitforlog_file {
	my ($self, $file, $regex) = @_;

	for (1 .. 100) {
		my $log = eval { $self->read_file($file) } || '';
		return 1 if $log =~ $regex;
		select undef, undef, undef, 0.1;
	}

	return 0;
}

sub logpos {
	my ($self) = @_;

	my $log = eval { $self->read_file('error.log') } || '';
	return length $log;
}

sub logtail {
	my ($self, $pos) = @_;

	my $log = eval { $self->read_file('error.log') } || '';
	return substr($log, $pos);
}

###############################################################################

sub http_hold_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		ReuseAddr => 1
	) or die "Can't create server socket: $!\n";

	$SIG{PIPE} = 'IGNORE';

	my $sel = IO::Select->new($server);
	my %buf;
	my %hold;
	my $body = 'x' x 262144;
	my $held_body = 'x' x 4096;

	while (my @ready = $sel->can_read()) {
		for my $sock (@ready) {
			if ($sock == $server) {
				my $client = $server->accept();
				next unless $client;
				$client->autoflush(1);
				$sel->add($client);
				$buf{"$client"} = '';
				next;
			}

			my $n = $sock->sysread(my $data, 4096);

			if (!$n) {
				$sel->remove($sock);
				delete $buf{"$sock"};
				delete $hold{"$sock"};
				close $sock;
				next;
			}

			$buf{"$sock"} .= $data;
			next unless $buf{"$sock"} =~ /\x0d\x0a\x0d\x0a/;

			my $req = delete $buf{"$sock"};

			if ($req =~ m{^GET /release }) {
				for my $h (values %hold) {
					$h->syswrite($held_body);
				}
				%hold = ();

				$sock->syswrite('HTTP/1.1 200 OK' . CRLF
					. 'Content-Length: 0' . CRLF . CRLF);

			} elsif ($req =~ m{^GET /hold}) {
				$sock->syswrite('HTTP/1.1 200 OK' . CRLF
					. 'Content-Length: ' . length($held_body) . CRLF
					. CRLF);
				$hold{"$sock"} = $sock;

			} elsif ($req =~ m{ /hints-d}) {
				$sock->syswrite('HTTP/1.1 103 ' . CRLF
					. 'Link: </delayed.css>; rel=preload' . CRLF
					. CRLF);
				$hold{"$sock"} = $sock;

			} elsif ($req =~ m{^GET /hints}) {
				$sock->syswrite('HTTP/1.1 103 ' . CRLF
					. 'Link: </style.css>; rel=preload; as=style' . CRLF
					. CRLF);
				$sock->syswrite('HTTP/1.1 200 OK' . CRLF
					. 'Content-Type: text/html' . CRLF
					. 'Content-Length: ' . length($body) . CRLF
					. CRLF . $body);

			} else {
				$sock->syswrite('HTTP/1.1 200 OK' . CRLF
					. 'Content-Type: text/html' . CRLF
					. 'Content-Length: ' . length($body) . CRLF
					. CRLF . $body);
			}
		}
	}
}

###############################################################################
