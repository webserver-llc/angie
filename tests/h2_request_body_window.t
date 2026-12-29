#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HTTP/2 request body window handling.
# Request body is read with various body and stream window sizes, including
# DATA frames split into partial frames, and with per-vhost http2 body
# preread size mismatches.  Stream window accounting is expected to stay
# consistent: no bogus WINDOW_UPDATE frames are expected to be sent, and
# body transfer is expected to complete with a correct response.  DATA
# frames delivered in several segments are also covered, as window updates
# may then be issued in arbitrary chunks while a frame is being processed.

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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy auth_request rewrite/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server_names_hash_bucket_size 64;

    server {
        listen       127.0.0.1:%%PORT_8082%%;

        location / {
            return 200 'SEE-THIS';
        }

        location /auth {
            return 204;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  default.example.com;

        http2 on;
        http2_body_preread_size 32k;

        location /unbuf {
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
            client_body_buffer_size 1k;
        }

        location /pre {
            auth_request /auth;
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
            client_body_buffer_size 1k;
        }

        location /auth {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/auth;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  small.example.com;

        http2 on;
        http2_body_preread_size 10;

        location /unbuf {
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
            client_body_buffer_size 1k;
        }

        location /pre {
            auth_request /auth;
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
            client_body_buffer_size 1k;
        }

        location /auth {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/auth;
        }
    }
}

EOF

$t->run();

###############################################################################

my %test_cases = (
    'body over window size' => \&over_window,
    'body over window size, split updates' => \&over_window_split,
    'body at window size' => \&at_window,
    'body split into partial frames' => \&split_frames,
    'mismatched preread size, split frames' => \&mismatch_split,
    'mismatched preread size, whole frame' => \&mismatch_frame,
    'mismatched preread size, over window' => \&mismatch_window,
    'mismatched preread size, many frames' => \&mismatch_frames,
    'preread body, then partial frame' => \&preread_split,
);

$t->plan(scalar keys %test_cases);
$t->run_tests(\%test_cases);

###############################################################################

# request body larger than the stream window size, sent in several DATA
# frames; window updates are expected to be issued as body is consumed

sub over_window {
	my ($self, $extra) = @_;

	my $f = get_body('/unbuf', 'content-length' => 65536);
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 5 unless $f;

	is($f->{upload}('x' x 20000, body_more => 1), 'x' x 20000,
		$extra->{test_case_name} . ' - part');
	is($f->{upload}('y' x 20000, body_more => 1), 'y' x 20000,
		$extra->{test_case_name} . ' - part 2');
	is($f->{upload}('z' x 25536), 'z' x 25536,
		$extra->{test_case_name} . ' - part 3');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

# same as above, with the DATA frame of the second part delivered in two
# segments; window updates issued while the frame is being processed are
# expected to be accumulated until the window covers the whole body

sub over_window_split {
	my ($self, $extra) = @_;

	my $f = get_body('/unbuf', 'content-length' => 65536);
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 5 unless $f;

	is($f->{upload}('x' x 20000, body_more => 1), 'x' x 20000,
		$extra->{test_case_name} . ' - part');
	is($f->{upload}('y' x 20000, body_more => 1, split => [ 10000 ]),
		'y' x 20000, $extra->{test_case_name} . ' - part 2');
	is($f->{upload}('z' x 25536), 'z' x 25536,
		$extra->{test_case_name} . ' - part 3');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

# request body exactly equal to the stream window size

sub at_window {
	my ($self, $extra) = @_;

	my $f = get_body('/unbuf', 'content-length' => 32768);
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 3 unless $f;

	is($f->{upload}('x' x 32768), 'x' x 32768,
		$extra->{test_case_name} . ' - body');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

# DATA frame split into partial frames; request body reading is resumed
# while a frame is being processed

sub split_frames {
	my ($self, $extra) = @_;

	my $f = get_body('/unbuf', 'content-length' => 10);
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 3 unless $f;

	is($f->{upload}('0123456789', split => [ 14 ]),
		'0123456789', $extra->{test_case_name} . ' - body');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

# request body read with a smaller http2_body_preread_size in the matching
# virtual host, DATA frame split into partial frames

sub mismatch_split {
	my ($self, $extra) = @_;

	my $f = get_body('/unbuf', 'content-length' => 5000,
		authority => 'small.example.com');
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 3 unless $f;

	is($f->{upload}('x' x 5000, split => [ (1024) x 5 ]),
		'x' x 5000, $extra->{test_case_name} . ' - body');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

# request body read with a smaller http2_body_preread_size in the matching
# virtual host, single DATA frame

sub mismatch_frame {
	my ($self, $extra) = @_;

	my $f = get_body('/unbuf', 'content-length' => 5000,
		authority => 'small.example.com');
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 3 unless $f;

	is($f->{upload}('x' x 5000), 'x' x 5000,
		$extra->{test_case_name} . ' - body');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

# request body larger than the stream window size read with a smaller
# http2_body_preread_size in the matching virtual host

sub mismatch_window {
	my ($self, $extra) = @_;

	my $f = get_body('/unbuf', 'content-length' => 65536,
		authority => 'small.example.com');
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 5 unless $f;

	is($f->{upload}('x' x 20000, body_more => 1), 'x' x 20000,
		$extra->{test_case_name} . ' - part');
	is($f->{upload}('y' x 20000, body_more => 1), 'y' x 20000,
		$extra->{test_case_name} . ' - part 2');
	is($f->{upload}('z' x 25536), 'z' x 25536,
		$extra->{test_case_name} . ' - part 3');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

# request body read with a smaller http2_body_preread_size in the matching
# virtual host, sent as a large number of small DATA frames

sub mismatch_frames {
	my ($self, $extra) = @_;

	my $f = get_body('/unbuf', 'content-length' => 20000,
		authority => 'small.example.com');
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 3 unless $f;

	is($f->{upload}('x' x 20000, body_split => [ (256) x 78 ]),
		'x' x 20000, $extra->{test_case_name} . ' - body');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

# request body partially pre-read into the preread buffer, the rest is
# sent in a DATA frame split into partial frames; the complete body is
# expected to reach the backend in order

sub preread_split {
	my ($self, $extra) = @_;

	my $f = get_body('/pre', 'content-length' => 200, body => 'a' x 100);
	ok($f, $extra->{test_case_name} . ' - request');

SKIP: {
skip "$extra->{test_case_name} failed", 3 unless $f;

	# the pre-read part may be read from the backend socket together with
	# the request headers or together with the rest of the body, so the
	# body is checked as the tail of everything the backend has read; the
	# final empty DATA frame completes the request and collects whatever
	# the previous reads have left behind

	my $body = 'a' x 100 . 'b' x 100;
	my $got = $f->{upload}('b' x 100, split => [ 14 ], body_more => 1);
	$got .= $f->{upload}('', wait => 0.2);

	is(substr($f->{headers} . $got, -length($body)), $body,
		$extra->{test_case_name} . ' - body');
	is($f->{http_end}(), 200, $extra->{test_case_name} . ' - response');
	cmp_ok($f->{win}(), '<=', 1 << 20, $extra->{test_case_name} . ' - window');

}
}

###############################################################################

sub get_body {
	my ($url, %extra) = @_;
	my ($server, $client, $f);

	$server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => port(8081),
		Listen => 5,
		Timeout => 3,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	my $s = Test::Nginx::HTTP2->new();
	my $sid = exists $extra{'content-length'}
		? $s->new_stream({ headers => [
			{ name => ':method', value => 'GET' },
			{ name => ':scheme', value => 'http' },
			{ name => ':path', value => $url, },
			{ name => ':authority',
				value => $extra{authority} || 'localhost' },
			{ name => 'content-length',
				value => $extra{'content-length'} }],
			body_more => 1,
			body => $extra{body} })
		: $s->new_stream({ path => $url, body_more => 1 });

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		local $SIG{PIPE} = sub { die "sigpipe\n" };
		alarm(5);

		$client = $server->accept() or die "accept failed\n";

		log2c("(new connection $client)");

		alarm(0);
	};
	alarm(0);
	if ($@) {
		log_in("died: $@");
		return undef;
	}

	$f->{headers} = backend_read($client);

	return undef unless $f->{headers};

	my $chunked = $f->{headers} =~ /chunked/;

	$f->{upload} = sub {
		my ($body, %extra) = @_;
		my $len = length($body);
		my $wait = $extra{wait};

		$s->h2_body($body, { %extra });

		$body = '';

		for (1 .. 10) {
			my $buf = backend_read($client, $wait) or return '';
			$body .= $buf;

			my $got = 0;
			$got += $chunked ? hex $_ : $_ for $chunked
				? $body =~ /(\w+)\x0d\x0a?\w+\x0d\x0a?/g
				: length($body);
			next if $chunked && !$extra{body_more}
				&& $buf !~ /^0\x0d\x0a?/m;
			last if $got >= $len;
		}

		return $body;
	};
	$f->{http_end} = sub {
		$client->write(<<EOF);
HTTP/1.1 200 OK
Connection: close

EOF

		$client->close;

		my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
		my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
		return $frame->{headers}->{':status'};
	};
	$f->{win} = sub {
		return $s->{streams}{$sid};
	};
	return $f;
}

sub backend_read {
	my ($s, $timo) = @_;
	my $buf = '';

	if (IO::Select->new($s)->can_read($timo || 8)) {
		$s->sysread($buf, 16384) or return;
		log2i($buf);
	}
	return $buf;
}

sub log2i { Test::Nginx::log_core('|| <<', @_); }
sub log2o { Test::Nginx::log_core('|| >>', @_); }
sub log2c { Test::Nginx::log_core('||', @_); }

###############################################################################
