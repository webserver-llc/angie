#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for HTTP/2 request body with "http2_body_preread_size" set to
# different values in different server blocks.
# The value of the default server block is used for the connection and
# request body reading is expected to work regardless of the value set
# in the server block selected by the ":authority" header.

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

        location / {
            add_header X-Body $request_body;
            proxy_pass http://127.0.0.1:%%PORT_8082%%/;
        }

        location /unbuf {
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        }

        location /pre {
            auth_request /auth;
            add_header X-Body $request_body;
            proxy_pass http://127.0.0.1:%%PORT_8082%%/;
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

        location / {
            add_header X-Body $request_body;
            proxy_pass http://127.0.0.1:%%PORT_8082%%/;
        }

        location /unbuf {
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        }

        location /pre {
            auth_request /auth;
            add_header X-Body $request_body;
            proxy_pass http://127.0.0.1:%%PORT_8082%%/;
        }

        location /auth {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/auth;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  large.example.com;

        http2 on;
        http2_body_preread_size 1m;

        location / {
            add_header X-Body $request_body;
            proxy_pass http://127.0.0.1:%%PORT_8082%%/;
        }

        location /unbuf {
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        }

        location /pre {
            auth_request /auth;
            add_header X-Body $request_body;
            proxy_pass http://127.0.0.1:%%PORT_8082%%/;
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
	'default server'                      => \&test_default,
	'vhost smaller preread, buffered'     => \&test_smaller_buffered,
	'vhost smaller preread, unbuffered'   => \&test_smaller_unbuffered,
	'vhost smaller preread, body preread' => \&test_smaller_preread,
	'vhost larger preread, buffered'      => \&test_larger_buffered,
	'vhost larger preread, unbuffered'    => \&test_larger_unbuffered,
	'vhost larger preread, body preread'  => \&test_larger_preread,
);

$t->plan(scalar keys %test_cases);

$t->run_tests(\%test_cases);

################################################################################

sub test_default {
	my $body = 'TEST';

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ host => 'default.example.com', body => $body });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	is($frame->{headers}->{':status'}, 200, 'default - status');
	is($frame->{headers}->{'x-body'}, $body, 'default - body');
}

sub test_smaller_buffered {
	my $body = 'TEST' x 25;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ host => 'small.example.com', body => $body,
		body_split => [50] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	is($frame->{headers}->{':status'}, 200, 'small buffered - status');
	is($frame->{headers}->{'x-body'}, $body, 'small buffered - body');
}

sub test_smaller_unbuffered {
	my $f = get_body('/unbuf', host => 'small.example.com',
		'content-length' => 10);

	ok($f, 'small unbuffered - request');

SKIP: {
skip 'small unbuffered failed', 3 unless $f;

	is($f->{upload}('01234', body_more => 1), '01234',
		'small unbuffered - part');
	is($f->{upload}('56789'), '56789', 'small unbuffered - part 2');
	is($f->{http_end}(), 200, 'small unbuffered - response');

}
}

sub test_smaller_preread {
	my $body = 'TEST' x 100;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ host => 'small.example.com', path => '/pre',
		body => $body });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	is($frame->{headers}->{':status'}, 200, 'small preread - status');
	is($frame->{headers}->{'x-body'}, $body, 'small preread - body');
}

sub test_larger_buffered {
	my $body = 'TEST' x 25;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ host => 'large.example.com', body => $body,
		body_split => [50] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	is($frame->{headers}->{':status'}, 200, 'large buffered - status');
	is($frame->{headers}->{'x-body'}, $body, 'large buffered - body');
}

sub test_larger_unbuffered {
	my $f = get_body('/unbuf', host => 'large.example.com',
		'content-length' => 10);

	ok($f, 'large unbuffered - request');

SKIP: {
skip 'large unbuffered failed', 3 unless $f;

	is($f->{upload}('01234', body_more => 1), '01234',
		'large unbuffered - part');
	is($f->{upload}('56789'), '56789', 'large unbuffered - part 2');
	is($f->{http_end}(), 200, 'large unbuffered - response');

}
}

sub test_larger_preread {
	my $body = 'TEST';

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ host => 'large.example.com', path => '/pre',
		body => $body });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	is($frame->{headers}->{':status'}, 200, 'large preread - status');
	is($frame->{headers}->{'x-body'}, $body, 'large preread - body');
}

################################################################################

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
			{ name => ':authority', value => $extra{host} || 'localhost' },
			{ name => 'content-length',
				value => $extra{'content-length'} }],
			body_more => 1 })
		: $s->new_stream({ path => $url,
			host => $extra{host} || 'localhost', body_more => 1 });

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
