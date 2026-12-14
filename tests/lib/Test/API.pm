package Test::API;

# (C) 2025 Web Server LLC

###############################################################################

use warnings;
use strict;

use Exporter qw/import/;
BEGIN {
	our @EXPORT_OK = qw/
		api_status traverse_api_status %STATUS_ZONES fill_status_zone
		check_status_zone check_no_status_zone wait_zone
	/;
}

use Test::Deep qw/any re hash_each subhashof cmp_deeply cmp_details deep_diag
	ignore/;
use Test::More;

use Test::Utils qw/:re :http get_json deep_merge get_caller wait_for/;

eval { require JSON; };
plan(skip_all => 'JSON is not installed') if $@;

# a single kept-alive connection to the API, reused by traverse_api_status();
# the peer may change between test sessions, so its path is remembered
my $conn;

my $re_405 = re('405 Method Not Allowed');

my %default_http_location_zone = (
	requests  => {
		total     => 0,
		discarded => 0,
	},
	responses => {},
	data      => {
		received  => 0,
		sent      => 0,
	},
);

my %default_http_server_zone = (
	requests  => {
		total      => 0,
		discarded  => 0,
		processing => 0,
	},
	responses => {},
	data      => {
		received   => 0,
		sent       => 0,
	},
	ssl       => {
		handshaked => 0,
		reuses     => 0,
		timedout   => 0,
		failed     => 0,
	},
);

my %default_stream_server_zone = (
	connections => {
		total               => 0,
		processing          => 0,
		discarded           => 0,
		passed              => 0,
	},
	sessions => {
		success             => 0,
		invalid             => 0,
		forbidden           => 0,
		internal_error      => 0,
		bad_gateway         => 0,
		service_unavailable => 0,
	},
	data => {
		received            => 0,
		sent                => 0,
	},
	ssl => {
		handshaked          => 0,
		reuses              => 0,
		timedout            => 0,
		failed              => 0,
	},
);

our %ZONE_PROFILES = (
	server => {
		defaults  => \%default_http_server_zone,
		zones     => sub { $_[0]->{server_zones}   // {} },
		zone_path => sub { "/status/http/server_zones/$_[0]" },
		api       => '/status/http/',
		autofill  => \&http_autofill,
	},
	location => {
		defaults  => \%default_http_location_zone,
		zones     => sub { $_[0]->{location_zones} // {} },
		zone_path => sub { "/status/http/location_zones/$_[0]" },
		api       => '/status/http/',
		autofill  => \&http_autofill,
	},
	stream => {
		defaults  => \%default_stream_server_zone,
		zones     => sub { $_[0] },
		zone_path => sub { "/status/stream/server_zones/$_[0]" },
		api       => '/status/stream/server_zones/',
	},
);

our %STATUS_ZONES;
our @STATUS_ZONE_TYPES = (qw(server location));

#-- helpers for status zone tests --#
sub http_autofill {
	my $expected = shift;

	my %expected = %{ $expected // {} };

	my $total = $expected->{requests}{total} // 0;
	return \%expected unless $total > 0;

	$expected{responses} //= {200 => $total};

	$expected{data} = { %{ $expected{data} // {} } };
	$expected{data}{received} //= $POSITIVE_NUM;
	$expected{data}{sent}     //= $POSITIVE_NUM;

	return \%expected;
}

sub fill_status_zone {
	my ($type, $zone, $add) = @_;

	my $profile = $ZONE_PROFILES{$type}
		or die "unknown zone profile '$type'";

	$STATUS_ZONES{$type}{$zone} = deep_merge($profile->{defaults}, $add // {});
}

sub check_status_zone {
	my ($type, $zone, $got, $expected, $subname) = @_;

	$subname = (defined $subname) ? ": $subname" : '';

	my @types = ($type eq 'all') ? @STATUS_ZONE_TYPES : ($type);

	my $ok = 1;
	foreach my $t (@types) {
		my $autofill = $ZONE_PROFILES{$t}{autofill};
		my $add = $autofill ? $autofill->($expected // {}) : $expected;

		fill_status_zone($t, $zone, $add // {});

		my $zones = $ZONE_PROFILES{$t}{zones}->($got);
		my $res = cmp_deeply($zones->{$zone}, $STATUS_ZONES{$t}{$zone},
			"'$zone' $t zone" . $subname);

		unless ($res) {
			diag explain {
				got      => $zones->{$zone},
				expected => $STATUS_ZONES{$t}{$zone},
				caller   => get_caller()
			};
		}

		$ok &&= $res;
	}

	return $ok;
}

sub check_no_status_zone {
	my ($type, $zone, $got) = @_;

	my @types = ($type eq 'all') ? @STATUS_ZONE_TYPES : ($type);
	foreach my $t (@types) {
		ok(!exists $ZONE_PROFILES{$t}{zones}->($got)->{$zone},
			"'$zone' $t zone does not exist");
	}
}

sub wait_zone {
	my ($type, $zone, $total) = @_;

	wait_for(
		sub {
			my $j = get_json("/status/http/${type}_zones/$zone/requests");
			($j->{processing} // 0) == 0 && $j->{total} == $total;
		},
		"zone '$zone' finalized ($total)"
	);
}

#-----------------------------------#

# describes the maximum set of allowed fields
sub api_status {
	my $t = shift;

	my $with_debug = $t->has_module('debug');
	my $with_http_metric = $t->has_module('http_metric');
	my $with_stream_metric = $t->has_module('stream_metric');

	my $build;
	if ($t->{_configure_args} =~ /--build=(?|'([^']+)'|(\S+))/) {
		$build = $1;
	}

	my $config = $t->read_file('nginx.conf');

	my $string_re = re(qr/^.+$/);

	my @acme_clients_conf = $config =~ /acme_client\s+([^;]+);/g;

	my $acme_client_default = {
		state       => any(qw/disabled ready requesting failed/),
		details     => $string_re,
		certificate => any(qw/valid expired missing mismatch error/),
	};

	my %acme_clients;
	foreach my $acme_client_conf (@acme_clients_conf) {
		my %acme_client = %{ $acme_client_default };

		my ($name) = $acme_client_conf =~ /^([^\s]+)/;

		if ($acme_client_conf =~ /\s+enabled=off/) {
			$acme_client{state}   = 'disabled';
			$acme_client{details} =
				'The client is disabled in the configuration.';
			$acme_clients{$name} = \%acme_client;

		} else {
			$acme_client{next_run} = $TIME_RE;
			$acme_clients{$name} = subhashof(\%acme_client);
		}
	}

	my $ssl = {
		failed     => $NUM_RE,
		handshaked => $NUM_RE,
		reuses     => $NUM_RE,
		timedout   => $NUM_RE,
	};

	my $data = {
		received => $NUM_RE,
		sent     => $NUM_RE
	};

	my $cache_read = {
		bytes     => $NUM_RE,
		responses => $NUM_RE,
	};

	my $cache = {
		%{ $cache_read },
		bytes_written     => $NUM_RE,
		responses_written => $NUM_RE
	};

	my $peer = {
		backup    => any(JSON::false(), JSON::true()),
		max_conns => $NUM_RE,
		($with_debug ? (refs => $NUM_RE) : ()),
		selected => subhashof({
			current => $NUM_RE,
			total   => $NUM_RE,
			last    => $TIME_RE,
		}),
		server  => $string_re,
		service => $string_re,
		sid     => $string_re,
		state   => $string_re,
		weight  => $NUM_RE,
	};

	my $limit_conns = hash_each({
		exhausted => $NUM_RE,
		passed    => $NUM_RE,
		rejected  => $NUM_RE,
		skipped   => $NUM_RE,
	});

	my $status = {
		angie => {
			address    => $string_re,
			(defined $build) ? (build => $build) : (),
			build_time => $TIME_RE,
			generation => $NUM_RE,
			load_time  => $TIME_RE,
			version    => re(qr/^(\d+\.)?(\d+\.)?(\d+|.+)?$/),
		},
		connections => {
			accepted => $NUM_RE,
			active   => $NUM_RE,
			dropped  => $NUM_RE,
			idle     => $NUM_RE,
		},
		http => subhashof({
			caches => hash_each(
				subhashof({
					bypass   => $cache,
					cold     => any(JSON::false(), JSON::true()),
					expired  => $cache,
					hit      => $cache_read,
					max_size => $NUM_RE,
					miss     => $cache,
					revalidated => $cache_read,
					size     => $NUM_RE,
					stale    => $cache_read,
					updating => $cache_read,
				})
			),
			($with_http_metric ? (metric_zones => hash_each(ignore())) : ()),
			limit_conns => $limit_conns,
			limit_reqs => hash_each({
				delayed   => $NUM_RE,
				exhausted => $NUM_RE,
				passed    => $NUM_RE,
				rejected  => $NUM_RE,
				skipped   => $NUM_RE,
			}),
			location_zones => hash_each({
				data => $data,
				requests => {
					discarded => $NUM_RE,
					total     => $NUM_RE
				},
				responses => hash_each($NUM_RE),
			}),
			server_zones => hash_each(
				subhashof({
					data => $data,
					responses => hash_each($NUM_RE),
					requests  => {
						discarded  => $NUM_RE,
						processing => $NUM_RE,
						total      => $NUM_RE,
					},
					ssl => $ssl,
				}),
			),
			upstreams => hash_each(
				subhashof({
					keepalive => $NUM_RE,
					peers => hash_each(
						subhashof({
							%{ $peer },
							data   => $data,
							responses => hash_each($NUM_RE),
							health => subhashof({
								downstart     => $TIME_RE,
								downtime      => $NUM_RE,
								fails         => $NUM_RE,
								unavailable   => $NUM_RE,
								header_time   => $NUM_RE,
								response_time => $NUM_RE,
							}),
						}),
					),
					($with_debug ? (zombies => $NUM_RE)    : ()),
					($with_debug ? (zone    => $string_re) : ()),
				}),
			),
			acme_clients => \%acme_clients,
		}),
		resolvers => hash_each({
			queries => {
				name => $NUM_RE,
				srv  => $NUM_RE,
				addr => $NUM_RE,
			},
			responses => {
				format_error   => $NUM_RE,
				not_found      => $NUM_RE,
				other          => $NUM_RE,
				refused        => $NUM_RE,
				server_failure => $NUM_RE,
				success        => $NUM_RE,
				timedout       => $NUM_RE,
				unimplemented  => $NUM_RE,
			},
			sent => {
				a    => $NUM_RE,
				aaaa => $NUM_RE,
				ptr  => $NUM_RE,
				srv  => $NUM_RE
			},
		}),
		slabs => hash_each({
			pages => {
				free => $NUM_RE,
				used => $NUM_RE,
			},
			slots => hash_each({
				fails => $NUM_RE,
				free  => $NUM_RE,
				reqs  => $NUM_RE,
				used  => $NUM_RE,
			}),
		}),
	};

	if ($config =~ /\s+stream\s+{/) {
		$status->{stream} = subhashof({
			limit_conns  => $limit_conns,
			($with_stream_metric ? (metric_zones => hash_each(ignore())) : ()),
			server_zones => hash_each(
				subhashof({
					data => $data,
					connections => {
						discarded  => $NUM_RE,
						processing => $NUM_RE,
						total      => $NUM_RE,
						passed     => $NUM_RE,
					},
					sessions => {
						bad_gateway         => $NUM_RE,
						forbidden           => $NUM_RE,
						internal_error      => $NUM_RE,
						invalid             => $NUM_RE,
						service_unavailable => $NUM_RE,
						success             => $NUM_RE,
					},
					ssl => $ssl,
				}),
			),
			upstreams => hash_each({
				peers => hash_each(
					subhashof({
						%{ $peer },
						data   => $data,
						health => subhashof({
							connect_time    => $NUM_RE,
							downstart       => $TIME_RE,
							downtime        => $NUM_RE,
							fails           => $NUM_RE,
							first_byte_time => $NUM_RE,
							last_byte_time  => $NUM_RE,
							unavailable     => $NUM_RE,
						}),
					}),
				),
				($with_debug ? (zombies => $NUM_RE)    : ()),
				($with_debug ? (zone    => $string_re) : ()),
			}),
		});
	}

	return $status;
}

# minimal HTTP/1.1 client for the API, so that a full traversal of the
# status tree needs a single connection instead of one per request;
# returns the {h, j} response structure or undef when the request failed
# to complete even after a reconnect

sub api_disconnect {
	return unless $conn;
	close $conn->{sock} if $conn->{sock};
	undef $conn;
}

sub api_request {
	my ($peer, $method, $uri, $body) = @_;

	my $req = http_request($method, $uri, $body, '1.1');

	for (1 .. 2) {
		api_disconnect() if $conn && $conn->{peer} ne $peer;

		unless ($conn) {
			my $s = http_connect(Peer => $peer);
			unless ($s) {
				diag "Can't connect to the API socket $peer: $!\n";
				return;
			}

			$conn = {peer => $peer, sock => $s};
		}

		my $response = http_roundtrip($conn->{sock}, $req);
		my $res = parse_json_response($response);

		if ($res->{h} && $res->{h} =~ /^HTTP\//) {
			# a response with "Connection: close" ends the session
			api_disconnect() if $res->{h} =~ /^Connection:\s*close\b/im;
			return $res;
		}

		# the kept-alive connection may have gone away, e.g. during a
		# reload, so reconnect once and retry the request
		api_disconnect();
	}

	return;
}

sub traverse_api_status {
	my @res = api_traverse(@_);

	# do not let the kept-alive connection outlive the traversal: an idle
	# connection to a retiring worker would delay a reload or a graceful stop
	api_disconnect();

	return @res;
}

sub api_traverse {
	my ($uri, $expected, %extra) = @_;

	my $optional = delete $extra{optional};

	my $peer = $extra{unix_socket_params} && $extra{unix_socket_params}{Peer};

	my $res = api_request($peer, 'GET', $uri);
	my $api_status = defined $res ? $res->{j} : undef;
	debug(explain($api_status)) if $ENV{TEST_ANGIE_API_VERBOSE};

	# An optional entity may legitimately disappear between the parent's GET
	# and this one (e.g. an ACME client's "next_run" is absent while the
	# client is renewing its certificate).

	if ($optional && ref $api_status eq 'HASH'
		&& defined $api_status->{error}
		&& $api_status->{error} eq 'PathNotFound')
	{
		debug("SKIP $uri (entity vanished)");
		return 1;
	}

	my ($ok, $stack) = cmp_details($api_status, $expected);
	unless ($ok) {
		diag("WARNING: GET $uri not OK");
		return 0, deep_diag($stack);
	}
	debug("GET $uri OK");

	(my $uri_short = $uri) =~ s/auto-generated-api/status/;

	my $got = api_request($peer, 'PUT', $uri, '{}');
	my $exp = {
		h => $re_405,
		j => {
			'description' => 'The PUT method is not allowed for the'
				. " requested API entity \"$uri_short\".",
			'error' => 'MethodNotAllowed'
		}
	};
	($ok, $stack) = cmp_details($got, $exp);

	unless ($ok) {
		diag("PUT $uri not OK");
		diag(explain({got => $got, expected => $exp}));
		return 0, deep_diag($stack);
	}
	debug("PUT $uri OK");

	$got = api_request($peer, 'DELETE', $uri);
	$exp = {
		h => $re_405,
		j => {
			'description' => 'The DELETE method is not allowed for the'
				. " requested API entity \"$uri_short\".",
			'error' => 'MethodNotAllowed'
		}
	};
	($ok, $stack) = cmp_details($got, $exp);

	unless ($ok) {
		diag("DELETE $uri not OK");
		diag(explain({got => $got, expected => $exp}));
		return 0, deep_diag($stack);
	}
	debug("DELETE $uri OK");

	$got = api_request($peer, 'PATCH', $uri, '{"a":"123"}');
	$exp = {
		h => $re_405,
		j => {
			'description' => 'The PATCH method is not allowed for the'
				. " requested API entity \"$uri_short\".",
			'error' => 'MethodNotAllowed'
		}
	};

	($ok, $stack) = cmp_details($got, $exp);

	unless ($ok) {
		diag("PATCH $uri not OK");
		diag(explain({got => $got, expected => $exp}));
		return 0, deep_diag($stack);
	}
	debug("PATCH $uri OK");

	return $ok
		unless ref $api_status eq 'HASH';

	my $optional_children = 0;

	if (ref $expected eq 'Test::Deep::SubHash') {
		$expected = $expected->{val};
		$optional_children = 1;
	}

	foreach my $key (keys %{ $api_status }) {
		next if $key eq 'config_files';

		if ($key =~ /^\//) {
			debug("SKIP uri $uri$key");
			next;
		}

		my $expected_val;
		if (ref $expected eq 'Test::Deep::HashEach') {
			$expected_val = $expected->{val};
		} elsif (ref $expected eq 'HASH') {
			$expected_val = $expected->{$key};
		} elsif (ref $expected eq 'Test::Deep::Ignore') {
			$expected_val = ignore();
		}

		my ($res, $details) = api_traverse("${uri}${key}/",
			$expected_val, %extra, optional => $optional_children);

		return $res, $details
			unless $res;
	}

	return 1;
}

sub debug {
	return unless $ENV{TEST_ANGIE_API_VERBOSE};
	diag(shift);
}

1;
