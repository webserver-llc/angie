#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for stream ssl statistics on rejected handshakes.

###############################################################################

use warnings;
use strict;

use Test::More;
use Test::Deep qw/ cmp_deeply superhashof /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;
use Test::Utils qw/ get_json get_json_stable /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'linux only test')
	if $^O ne 'linux';

my $t = Test::Nginx->new()
	->has(qw/http_api stream stream_ssl stream_return sni socket_ssl_sni/)
	->has_daemon('openssl')->plan(8);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen %%PORT_8080%%;

        location /status/ {
            api /status/;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen       %%PORT_8081%% ssl deferred;
        server_name  rejected;

        ssl_reject_handshake on;

        status_zone  reject;

        return       $ssl_server_name;
    }

    server {
        listen       %%PORT_8081%% ssl;
        server_name  accepted;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        status_zone  accept;

        return       $ssl_server_name;
    }
}

EOF

$t->prepare_ssl();
$t->run();

###############################################################################

# rejected handshake is accounted in ssl.failed

like(get('rejected'), qr/unrecognized name/, 'handshake rejected');

my $j = get_json('/status/stream/server_zones/reject');

my $expected_ssl = {
	handshaked => 0,
	reuses     => 0,
	timedout   => 0,
	failed     => 1
};
cmp_deeply($j->{ssl}, $expected_ssl, 'reject: ssl');

is($j->{sessions}{internal_error}, 1, 'reject: sessions internal_error');
is($j->{sessions}{success}, 0, 'reject: sessions success');

# successful handshake is still accounted properly

like(get('accepted'), qr/accepted/, 'handshake accepted');

$j = get_json_stable(
	'/status/stream/server_zones/accept',
	superhashof({sessions => superhashof({success => 1})}),
	'accept: sessions success'
);

$expected_ssl = {
	handshaked => 1,
	reuses     => 0,
	timedout   => 0,
	failed     => 0
};
cmp_deeply($j->{ssl}, $expected_ssl, 'accept: ssl');

is($j->{sessions}{internal_error}, 0, 'accept: sessions internal_error');

###############################################################################

sub get {
	my ($host) = @_;

	my $s = stream(
		PeerAddr => '127.0.0.1:' . port(8081),
		SSL => 1,
		SSL_hostname => $host
	);

	return $s->read() || $@;
}

###############################################################################
