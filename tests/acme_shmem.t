#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Regression test for the shared key authorization slot used by the
# HTTP-01 and DNS-01 challenge handlers.
#
# A fake ACME server runs two sessions: an HTTP-01 session that fills
# the slot with a key authorization, and a DNS-01 session whose token
# has the same length as that key authorization.  Without the fix:
#   - the key authorization is served as a DNS TXT record while the
#     HTTP-01 challenge is pending (leak of the account thumbprint);
#   - the HTTP challenge handler matches request tokens against the
#     stale tail of the previous key authorization out of bounds and
#     answers 200 to a probe built from that stale data (leak oracle).
# With the fix the states are separated and neither leak is possible.

###############################################################################

use warnings;
use strict;

use IO::Select;
use IO::Socket::INET;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/acme/)->skip_api_check()->plan(6);

my $d = $t->testdir();

my $acme_port = port(8901);          # the fake ACME server
my $challenge_port = port(8902);     # the HTTP-01 challenge probe target
my $dns_port = port(8903, udp => 1); # the DNS-01 TXT record probe target

my $fill_token = 'A' x 60;
my $dns_token = 'B' x 104;    # 60 + 1 + 43 == fill key authorization length

$t->run_daemon(\&acme_daemon, $acme_port, $d);

# wait for the fake ACME server to bind its socket before starting
# Angie: with "retry_after_error=off" a single failed connection would
# disable the client for good

for (1 .. 100) {
	last if -e "$d/daemon.ready";
	select undef, undef, undef, 0.1;
}

die "fake ACME server failed to start" unless -e "$d/daemon.ready";

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    acme_http_port %%PORT_8902%%;
    acme_dns_port 127.0.0.1:%%PORT_8903_UDP%%;

    acme_client fill http://127.0.0.1:%%PORT_8901%%/dir
                challenge=http retry_after_error=off;
    acme_client dns  http://127.0.0.1:%%PORT_8901%%/dir
                challenge=dns retry_after_error=off;

    server {
        listen          127.0.0.1:%%PORT_8904%%;
        server_name     example.com;

        acme            fill;
        acme            dns;
    }
}

EOF

$t->run();

###############################################################################

# phase 1: the HTTP-01 session writes the key authorization

my ($status, $body) = (0, '');

for (1 .. 50) {
	($status, $body) = probe($fill_token);
	last if $status == 200;
	select undef, undef, undef, 0.1;
}

is($status, 200, 'HTTP-01 challenge answered while in state');

my $fill_key_auth = $body;

ok(length($fill_key_auth) == 104 && $fill_key_auth =~ /^A{60}\./s,
	'key authorization captured');

# the key authorization must not be visible through the DNS responder
# while the HTTP-01 challenge is pending

my $txt = txt_query();

SKIP: {
	skip 'key authorization not captured', 1
		unless length $fill_key_auth;

	is(index($txt, $fill_key_auth), -1,
		'no key authorization leak via DNS during HTTP-01');
}

# end the fill session; its stale tail stays in the slot

$t->write_file('done1', '1');

# phase 2: the DNS-01 session overwrites the head of the slot with the
# digest but leaves the stale tail in place

my $digest = '';

for (1 .. 25) {
	$digest = txt_value(txt_query());
	last if length($digest) == 43;
	select undef, undef, undef, 0.1;
}

is(length($digest), 43, 'DNS-01 digest served while in state');

# a probe matching digest || stale tail must not be accepted: only 43
# bytes of the slot hold the digest, the tail is stale data

my $probe = $digest . substr($fill_key_auth, 43);

($status, $body) = probe($probe);

isnt($status, 200, 'no stale data leak via HTTP challenge during DNS-01');

my $mutated = $digest . 'B' . substr($fill_key_auth, 44);

($status, $body) = probe($mutated);

isnt($status, 200, 'mutated probe rejected');

$t->write_file('done2', '1');

###############################################################################

sub probe {
	my ($token) = @_;

	my $s = IO::Socket::INET->new(
		PeerAddr => '127.0.0.1',
		PeerPort => $challenge_port,
		Proto => 'tcp',
		Timeout => 2
	);

	return (0, '') unless $s;

	$s->autoflush(1);

	print $s 'GET /.well-known/acme-challenge/' . $token
		. " HTTP/1.0\r\nHost: probe\r\n\r\n";

	my $resp = '';

	if (IO::Select->new($s)->can_read(2)) {
		while (<$s>) {
			$resp .= $_;
		}
	}

	close $s;

	return (0, '') unless $resp;

	my ($code) = $resp =~ m{^HTTP/\S+\s+(\d+)};
	my (undef, $body) = split(/\r\n\r\n/, $resp, 2);

	return ($code || 0, $body || '');
}

sub txt_query {
	my $q = pack('nnnnnn', 0x1234, 0x0100, 1, 0, 0, 0);

	for my $label ('_acme-challenge', 'example', 'com') {
		$q .= chr(length($label)) . $label;
	}

	$q .= "\0" . pack('nn', 16, 1);

	my $s = IO::Socket::INET->new(
		PeerAddr => '127.0.0.1',
		PeerPort => $dns_port,
		Proto => 'udp'
	);

	return '' unless $s;

	$s->send($q);

	my $sel = IO::Select->new($s);
	return '' unless $sel->can_read(0.5);

	my $resp = '';
	$s->recv($resp, 4096);
	close $s;

	return $resp;
}

sub txt_value {
	my ($resp) = @_;

	return '' if length($resp) < 30;

	# ANCOUNT
	return '' unless unpack('n', substr($resp, 6, 2)) == 1;

	my $off = 12;

	while ($off < length($resp)) {
		my $len = ord(substr($resp, $off, 1));
		$off += 1 + $len;
		last unless $len;
	}

	$off += 4;    # QTYPE + QCLASS
	$off += 12;   # NAME + TYPE + CLASS + TTL + RDLENGTH

	return '' if $off >= length($resp);

	my $len = ord(substr($resp, $off, 1));
	$off++;

	return substr($resp, $off, $len);
}

###############################################################################

sub acme_daemon {
	my ($port, $dir) = @_;

	my $session = 0;
	my %seen;

	my $server = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Proto => 'tcp',
		Listen => 5,
		Reuse => 1
	) or die "can't create listener: $!";

	open my $fh, '>', "$dir/daemon.ready";
	close $fh;

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $head = '';
		while (<$client>) {
			$head .= $_;
			last if /^\x0d?\x0a$/;
		}

		my ($len) = $head =~ /content-length:\s*(\d+)/i;

		my $body = '';

		while (length($body) < ($len || 0)) {
			my $chunk;
			my $n = read($client, $chunk, ($len || 0) - length($body));
			last unless $n;
			$body .= $chunk;
		}

		my (undef, $uri) = $head =~ /^(\S+)\s+(\S+)/;

		my ($code, $resp) = (200, '{}');
		my @extra;

		if ($uri eq '/dir') {
			$resp = '{"newNonce":"http://127.0.0.1:' . $port
				. '/nonce","newAccount":"http://127.0.0.1:' . $port
				. '/new-acct","newOrder":"http://127.0.0.1:' . $port
				. '/new-order"}';

		} elsif ($uri eq '/new-acct') {
			@extra = ('Location: http://127.0.0.1:' . $port . '/acct/1');

		} elsif ($uri eq '/new-order') {
			$session++;
			$code = 201;
			@extra = ('Location: http://127.0.0.1:' . $port
				. '/order/' . $session);
			$resp = '{"status":"pending","authorizations":'
				. '["http://127.0.0.1:' . $port . '/authz/'
				. $session . '"]}';

		} elsif ($uri =~ m{^/authz/(\d+)$}) {
			my ($type, $token) = $1 == 1
				? ('http-01', $fill_token)
				: ('dns-01', $dns_token);
			$resp = '{"status":"pending","identifier":{"type":"dns",'
				. '"value":"example.com"},"challenges":[{"type":"'
				. $type . '","url":"http://127.0.0.1:' . $port
				. '/chal/' . $1 . '","token":"' . $token
				. '","status":"pending"}]}';

		} elsif ($uri =~ m{^/chal/(\d+)$}) {
			my $n = $1;
			if (!$seen{$uri}++) {
				$resp = '{"status":"pending"}';

			} elsif (-e "$dir/done$n") {
				$resp = '{"status":"invalid"}';

			} else {
				$resp = '{"status":"pending"}';
			}

		} else {
			($code, $resp) = (404, '{}');
		}

		print $client 'HTTP/1.1 ' . $code . ' '
			. ($code == 201 ? 'Created' : $code == 404
				? 'Not Found' : 'OK')
			. "\r\nContent-Type: application/json\r\n"
			. 'Content-Length: ' . length($resp) . "\r\n"
			. "Replay-Nonce: nonce\r\n"
			. join('', map { "$_\r\n" } @extra)
			. "Connection: close\r\n\r\n" . $resp;

		close $client;
	}
}

###############################################################################
