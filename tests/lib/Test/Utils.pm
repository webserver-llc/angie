package Test::Utils;

# (C) 2024 Web Server LLC

# Miscellaneous utils for testing

###############################################################################

use warnings;
use strict;

use Exporter qw/import/;
BEGIN {
	our @EXPORT_OK = qw/ get_json get_json_stable put_json delete_json
		patch_json annotate getconn hash_like stream_daemon
		socket_read log2i log2o log2c trim
		read_http_response parse_json_response read_http_header http_request
		http_connect http_roundtrip
		$TIME_RE $NUM_RE $POSITIVE_NUM is_positive_num get_caller
		wait_for wait_until get_primary_user_group deep_merge
		rosa13_broken_x265 ubuntu24_broken_libheif
	/;

	our %EXPORT_TAGS = (
		json => [
			qw/ get_json get_json_stable put_json delete_json patch_json /
		],
		http => [ qw/ read_http_header read_http_response http_request
			http_connect http_roundtrip parse_json_response / ],
		log  => [ qw/ log2i log2o log2c / ],
		re   => [ qw/ $TIME_RE $NUM_RE $POSITIVE_NUM is_positive_num / ],
	);
}

use Cwd qw/ abs_path /;
use IO::Select;
use IO::Socket qw/ SHUT_WR TCP_MAXSEG TCP_NODELAY IPPROTO_TCP /;
use IO::Socket::UNIX;
use List::Util qw/ sum0 /;
use Time::HiRes qw/ time /;
use Test::More;
use Test::Deep qw/ re code eq_deeply cmp_deeply /;

use Test::Nginx qw/ http http_get log_in log_out /;

eval { require JSON; };
plan(skip_all => 'JSON is not installed') if $@;

my $jobj = JSON->new->allow_nonref;

# ISO8601: "1970-01-01T00:00:00.000Z", .000 is optional
our $TIME_RE = re(qr/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/);
our $NUM_RE  = re(qr/^\d+$/);
our $POSITIVE_NUM = code(\&is_positive_num);

sub is_positive_num {
	my ($a) = shift;

	return (0, "'$a' is not a number")
		unless ($a !~ $NUM_RE);
	return (0, "'$a' is not a positive number")
		unless $a > 0;
	return 1;
}

sub parse_json_response {
	my $response = shift;

	my ($headers, $body) = split /\n\r/, $response, 2;

	# allows to accept scalars as valid JSON
	my $json = eval { $jobj->decode($body // '') };

	return {h => $headers, j => $json};
}

sub get_json {
	my ($uri, %extra) = @_;

	my $res = parse_json_response(http_get($uri, %extra));
	return $res->{j};
}

# poll the $url until it returns the expected values
sub get_json_stable {
	my ($url, $want, $name, $delay) = @_;

	$delay //= 1;
	my $beat = 0.02;

	my $j;
	for (1 .. int($delay / $beat)) {
		$j = get_json($url);
		last if eq_deeply($j, $want);
		select undef, undef, undef, $beat;
	}
	cmp_deeply($j, $want, $name);

	return $j;
}

sub put_json {
	my ($uri, $jbody, $asis, %extra) = @_;
	return send_json('PUT', $uri, $jbody, $asis, %extra);
}

sub patch_json {
	my ($uri, $jbody, $asis, %extra) = @_;
	return send_json('PATCH', $uri, $jbody, $asis, %extra);
}

sub delete_json {
	my ($uri, %extra) = @_;

	my $response = http_delete($uri, %extra);
	return parse_json_response($response);
}

sub send_json {
	my ($method, $uri, $jbody, $asis, %extra) = @_;

	my $payload = ($asis) ? $jbody : $jobj->encode($jbody);
	my $response = http(http_request($method, $uri, $payload), %extra);

	return parse_json_response($response);
}

sub http_delete($;%) {
	my ($url, %extra) = @_;
	return http(http_request('DELETE', $url), %extra);
}

sub http_request {
	my ($method, $url, $body, $proto) = @_;

	$proto //= '1.0';
	my $req = "$method $url HTTP/$proto\r\nHost: localhost\r\n";

	if (defined $body) {
		my $clen = do { use bytes; length $body };
		$req .= "Content-Length: $clen\r\n";
	}

	$req .= "\r\n";
	$req .= $body if defined $body;

	return $req;
}

sub annotate {
	my ($tc) = @_;

	my $tname = (split(/::/, (caller(1))[3]))[1];
	note("***  $tname: $tc");
}

# opens connection to a specified host and port
sub getconn {
	my ($host, $port) = @_;

	http_connect(PeerHost => $host, PeerPort => $port)
		or die "Can't connect to nginx: $!\n";
}

# compares two hashes with some allowance
# for example, the following statement is considered true:
#	hash_like({a => 10, b => 5}, {a => 8, b => 7}, 2)
sub hash_like {
	my ($got, $expected, $allowance, $test_name) = @_;

	$allowance //= 0;

	my $got_total      = sum0 values %{ $got      // {} };
	my $expected_total = sum0 values %{ $expected // {} };

	my $pass = 0;

	if ($got_total == $expected_total) {

		$pass = 1;
		foreach my $key (keys %{$expected}) {
			if (abs(($got->{$key} // 0) - $expected->{$key}) > $allowance) {
				$pass = 0;
				last;
			}
		}
	}

	return 1
		if ok($pass == 1, "$test_name");

	diag(explain({
		caller => get_caller(),
		test_name => $test_name, allowance => $allowance,
		got => $got, expected => $expected,
	}));
}

# reads response from socket until $trailing_char at the end of the input
sub socket_read {
	my ($s, %extra) = @_;

	my $data = '';
	$s->blocking(0);
	while (IO::Select->new($s)->can_read($extra{timeout} // 3)) {
		my $bytes_read = sysread($s, my $buffer, 4096);
		if (!defined $bytes_read) {
			diag("socket_read(): error while reading from socket: $!");
			last;
		}

		last if $bytes_read == 0;

		$data .= $buffer;

		last if defined $extra{trailing_char}
			&& $buffer =~ /\Q$extra{trailing_char}\E$/;
	}

	log_in($data);
	return $data;
}

sub socket_write {
	my ($s, $message, %extra) = @_;

	local $SIG{PIPE} = 'IGNORE';

	$s->blocking(0);
	while (IO::Select->new($s)->can_write($extra{timeout} // 1.5)) {
		my $bytes_written = $s->syswrite($message);
		if (!defined $bytes_written) {
			note("socket_write(): error while writing to socket: $!");
			last;
		}

		last if $bytes_written == 0;

		log_out(substr($message, 0, $bytes_written));

		$message = substr($message, $bytes_written);
		last unless length $message;
	}

	if (length $message) {
		$s->close();
	}
}

sub stream_daemon {
	my $port   = shift;
	my $params = shift // {};

	my $server = IO::Socket::INET->new(
		Proto     => $params->{proto} // 'tcp',
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Listen    => 5,
		Reuse     => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	$server->setsockopt(IPPROTO_TCP, TCP_NODELAY, $params->{tcp_nodelay})
		if defined $params->{tcp_nodelay};

	$server->setsockopt(IPPROTO_TCP, TCP_MAXSEG, $params->{tcp_maxseg})
		if defined $params->{tcp_maxseg};

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $client_port = $client->sockport();
		log2c("(new connection to $client_port)");

		my $input = socket_read($client,
			trailing_char => $params->{trailing_char} // '$');
		log2i("$client_port $input");

		my $output = $client_port;
		my $output_length = length $output;
		if (defined $params->{response_length}) {
			my $response_length = $params->{response_length};

			if ($response_length < $output_length) {
				die "response_length can't be less than $output_length"
					. " ($response_length requested, output = '$output')";
			}

			$output = $output x ($response_length / $output_length);
			if (length $output < $response_length) {
				$output .= '.' x ($response_length - length $output);
			}
		}
		log2o("$client_port $output");

		socket_write($client, $output);

		$client->shutdown(SHUT_WR);
		log2c("(connection to $client_port closed)")
	}
}

sub log2i { Test::Nginx::log_core('|| <<', @_); }
sub log2o { Test::Nginx::log_core('|| >>', @_); }
sub log2c { Test::Nginx::log_core('||', @_); }

sub trim {
	my $string = shift;
	$string =~ s/^\s+|\s+$//g;
	return $string;
}

sub read_http_header {
	my ($s) = @_;

	my $buf = '';
	while ($buf !~ /\r\n\r\n$/s) {
		my $r = sysread($s, my $c, 4096);
		last if !defined($r) || $r == 0;
		$buf .= $c;
	}

	return $buf;
}

# reads an HTTP response from a socket, parsing the headers and body
# using Content-Length; the Content-Length header is required
sub read_http_response {
	my ($socket, $timeout) = @_;

	my $deadline = time() + ($timeout // 8);

	my $data = '';
	for (;;) {
		my $sep = index($data, "\r\n\r\n");

		if ($sep >= 0) {
			my $headers = substr($data, 0, $sep);
			my $body    = substr($data, $sep + 4);

			my ($clen) = $headers =~ /^Content-Length:\s*(\d+)/mi;

			return $data if !defined $clen || length($body) >= $clen;
		}

		my $left = $deadline - time();
		last if $left <= 0;

		last unless IO::Select->new($socket)->can_read($left);

		my $read = sysread($socket, my $chunk, 4096);

		# an interrupted read just misses the already reported data
		next if !defined $read && $!{EINTR};

		last unless defined $read && $read > 0; # error or premature close

		$data .= $chunk;
	}

	return '';
}

# persistent HTTP/1.1 session primitives: connect once with http_connect()
# and then send many requests through the same socket with http_roundtrip()
#
# http_connect() takes the IO::Socket constructor keys: Peer => $path for
# a unix socket, PeerAddr => 'host:port' for TCP, Timeout => $timeout for
# socket connection timeout; it returns the socket or undef on failure
sub http_connect {
	my (%extra) = @_;

	$extra{Timeout} //= 8;

	unless (defined $extra{Peer}) {
		$extra{PeerHost} //= '127.0.0.1';
		return IO::Socket::INET->new(Proto => 'tcp', %extra);
	}

	return IO::Socket::UNIX->new(%extra);
}

# sends a request over a socket connected by http_connect() and reads
# a single response back without closing the socket; returns the raw
# response string, empty on incomplete response
sub http_roundtrip {
	my ($s, $request, $timeout) = @_;

	local $SIG{PIPE} = 'IGNORE';

	log_out($request);

	eval { $s->print($request) };

	my $response = read_http_response($s, $timeout);
	log_in($response);

	return $response;
}

sub get_caller {
	my @stack;
	my $i = 0;

	while (my @frame = caller($i++)) {
		# package (unused), filename, line number
		my (undef, $fname, $line) = @frame;

		my ($base) = $fname =~ /([^\/]+)$/;

		push @stack, "$base:$line";
	}

	return @stack ? join(" > ", reverse @stack) : 'unknown';
}

# silently polls the condition with a growing interval capped at the
# specified maximum, so fast state changes are detected early while
# slow ones do not spend the budget on frequent requests
sub wait_until (&%) {
	my ($condition, %extra) = @_;

	my $timeout = $extra{timeout}      // 60;
	my $beat    = $extra{beat}         // 0.05;
	my $max     = $extra{max_interval} // 0.5;

	my $deadline = time() + $timeout;
	for (;;) {
		return 1 if $condition->();

		my $left = $deadline - time();
		last if $left <= 0;

		$beat = $max  if $beat > $max;
		$beat = $left if $beat > $left;

		select undef, undef, undef, $beat;

		$beat *= 2;
	}

	return 0;
}

sub wait_for {
	my ($condition, $info, $delay) = @_;

	my $sec = $delay // 20;
	my $s = 0;

	my $ok = 0;
	for (1 .. ($sec * 10)) {
		if ($condition->()) {
			$ok = 1;
			last;
		}

		$s += 0.1;
		select undef, undef, undef, 0.1;
	}

	unless ($ok) {
		my $c = get_caller();
		diag("Timeout waiting for '$info' after $sec seconds ($c)");
	}

	ok($ok, "Condition '$info' met in $s s");

	return $ok;
}

sub get_primary_user_group {
	my $username = shift // 'root';

	my $gid = (getpwnam($username))[3];

	unless (defined $gid) {
		diag("User $username not found");
		return;
	}

	my $group_name = getgrgid($gid);

	unless (defined $group_name) {
		diag("Group with GID $gid (primary group of $username) not found");
		return $group_name;
	}

	return $group_name;
}

sub deep_merge {
	my ($left, $right) = @_;

	my $merged = {};

	foreach my $key (keys %{ $left }) {
		unless (exists $right->{$key} && !defined $right->{$key}) {
			if (ref($left->{$key}) eq 'HASH') {
				$merged->{$key} = { %{ $left->{$key} } };
			} else {
				$merged->{$key} = $left->{$key};
			}
		}
	}

	foreach my $key (keys %{ $right }) {
		if (exists $merged->{$key} && ref($merged->{$key}) eq 'HASH'
			&& ref($right->{$key}) eq 'HASH')
		{
			$merged->{$key} = deep_merge($merged->{$key}, $right->{$key});
		}
		elsif (defined $right->{$key}) {
			$merged->{$key} = $right->{$key};
		}
	}

	return $merged;
}

sub os_release_field {
	my ($field) = @_;

	open(my $fh, '<', '/etc/os-release') or return '';
	my $data = do { local $/; <$fh> };
	close($fh);

	return ($data =~ /^$field=["']?([^"'\s]+)/m) ? $1 : '';
}

sub rosa13_broken_x265 {
	return 0 if os_release_field('ID') ne 'rosa';
	return 0 if os_release_field('VERSION_ID') ne '13';

	return (-e '/usr/lib64/libx265.so.212') ? 1 : 0;
}

sub ubuntu24_broken_libheif {
	my ($t) = @_;

	# the 1.17.6 release itself is fine, only its Ubuntu 24.04 backports
	# crash worker processes when handling AVIF/HEIC images: the
	# CVE-2026-84449 backport, introduced in 1.17.6-1ubuntu4.9, lost the
	# NULL guard for the optional out_stride argument of
	# heif_image_get_plane_readonly(), which libgd 2.3.3 relies on
	# (https://bugs.launchpad.net/bugs/2194184).
	#
	# Rather than enumerating point releases one by one, treat the whole
	# range starting at the commit's introduction as broken; when an SRU
	# with a fix is released, set $fixed to its version (or drop this
	# helper entirely).

	my $broken_from = '1.17.6-1ubuntu4.9';
	my $fixed = undef; # e.g. '1.17.6-1ubuntu4.13', when published

	return 0 if os_release_field('ID') ne 'ubuntu';
	return 0 if os_release_field('VERSION_ID') ne '24.04';

	# libheif may be linked against the main binary or, when the image
	# filter module is built dynamically, against the module binary, so
	# check both

	my $globals = $t->test_globals();

	my @binaries = ($Test::Nginx::NGINX);
	my %seen;

	while ($globals =~ /load_module\s+(?:'([^']+)'|"([^"]+)"|([^;"\s]+))/g) {
		my $module = defined $1 ? $1 : defined $2 ? $2 : $3;
		push @binaries, $module if !$seen{$module}++;
	}

	foreach my $binary (@binaries) {
		my ($libheif) = `ldd $binary 2>/dev/null`
			=~ m{^\s*libheif\.so\.\S+\s+=>\s+(/\S+)}m;

		next if !defined $libheif;

		# ldd may resolve the library through the /lib symlink (usrmerge),
		# while the dpkg database only knows files by their real path
		$libheif = abs_path($libheif) || $libheif;

		# keep the ":arch" qualifier, if present, to query the very instance
		# of the package owning the library (dpkg -W prints every matching
		# architecture otherwise)
		my ($package) = `dpkg -S $libheif 2>/dev/null` =~ /^(\S+):/m;

		# the library is not owned by a system package, e.g. it was linked
		# with a custom one (--with-ld-opt=-Wl,-rpath,...), whose version
		# can't be determined
		next if !defined $package;

		my ($libversion) = `dpkg-query -W -f='\${Version}\\n' $package 2>/dev/null`
			=~ /^(\S+)/;

		next if !defined $libversion;

		next if !dpkg_version_compare($libversion, 'ge', $broken_from);

		return 1 if !defined $fixed;
		return 1 if dpkg_version_compare($libversion, 'lt', $fixed);
	}

	return 0;
}

sub dpkg_version_compare {
	my ($a, $op, $b) = @_;
	return system('dpkg', '--compare-versions', $a, $op, $b) == 0;
}

1;
