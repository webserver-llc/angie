package Test::Docker;

# (C) 2025 Web Server LLC

# Helper for nginx Docker tests.

###############################################################################

use warnings;
use strict;

use File::Basename;
use IO::Socket::INET;
use POSIX qw/_exit/;
use Test::More;

sub new {
	my $class  = shift;
	my $params = shift // {};

	my $container_engine = $params->{container_engine} // 'docker';
	die 'Incorrect container engine'
		unless $container_engine =~ /^(?:docker|podman)$/;

	unless (`which $container_engine 2>/dev/null`) {
		die "no $container_engine";
	}

	my $error = `$container_engine -v 2>&1 1>/dev/null`;
	my $exit_code = $?;
	unless (($exit_code >> 8) == 0) {
		die "incorrect $container_engine setup: $error";
	}

	my $networks = $params->{networks}
		// ['angie_test_net_' . basename($0, qw(.t))];

	my $self = bless {
		_initialized     => 0,
		container_engine => $container_engine,
		networks         => $networks,
		registry         => $ENV{TEST_ANGIE_DOCKER_REGISTRY} // 'docker.io',
	}, $class;

	$self->_init_endpoint($params);
	$self->_test_endpoint();

	# enable cleanup in DESTROY before _test_network
	$self->{_initialized} = 1;

	$self->_test_network();

	# basic container check
	note("basic $container_engine container check ...");
	$self->start_containers(1, '');
	$self->stop_containers();
	note("basic $container_engine container check: passed");

	return $self;
}

sub _init_endpoint {
	my ($self, $params) = @_;

	if (defined $params->{endpoint}) {
		$self->{endpoint} = $params->{endpoint};
		return 1;
	}

	if ($self->{container_engine} eq 'docker') {
		$self->{endpoint} = 'unix:/var/run/docker.sock';
		return 1;
	}

	my @socket_locations = (
		'/tmp/podman.sock', # this is the preferrable endpoint for podman
		'/run/podman/podman.sock' # rootful podman socket location
	);
	# this is the default endpoint on most systems
	push @socket_locations, $ENV{XDG_RUNTIME_DIR} . '/podman/podman.sock'
		if defined $ENV{XDG_RUNTIME_DIR};

	foreach my $socket (@socket_locations) {
		note("checking podman socket $socket...");

		if (-e $socket) {
			if (-w $socket) {
				$self->{endpoint} = "unix:$socket";
				note("socket $socket: exists and writable");
				last;
			} else {
				note("socket $socket: exists but not writable, skipping");
			}
		} else {
			note("socket $socket: not found");
		}
	}

	die 'incorrect podman setup: none of the known endpoints exists'
		unless defined $self->{endpoint};

	return 1;
}

sub _test_endpoint {
	my ($self) = @_;

	my $container_engine = $self->{container_engine};

	if ($self->{endpoint} =~ /^unix:(.+)$/) {
		my $socket = $1;
		unless (-e $socket) {
			die "incorrect $container_engine setup: $socket is missing";
		}
		unless (-w $socket) {
			die "incorrect $container_engine setup: $socket"
				. ' is not writable';
		}
	} elsif ($self->{endpoint} =~ /^http:\/\/(.+)$/) {
		my $host = $1;

		# try to connect to socket
		my $s = IO::Socket::INET->new(
			Proto    => 'tcp',
			PeerAddr => $host,
			Timeout  => 5,
		)
			or die "http endpoint for $container_engine API is not configured";

		my $request = <<"EOF";
GET /version HTTP/1.0
Host: $host

EOF

		my $res = $s->send($request);
		die "send failed: $!\n"
			unless defined $res;

		my $buffer;
		$res = $s->recv($buffer, 1024);
		die "recv failed: $!\n"
			unless defined $res;

		$s->close();

		die "http endpoint for $container_engine API is not configured"
			unless $buffer && $buffer =~ /$container_engine/i;

	} elsif ($self->{endpoint} =~ /^https:/) {
		die 'https endpoints are not yet working';
	} else {
		die 'incorrect endpoint';
	}

	return 1;
}

sub _test_network {
	my ($self) = @_;

	my $container_engine = $self->{container_engine};

	foreach my $network (@{ $self->{networks} }) {
		# a crashed run may have left a network and its containers
		# behind, in which case the creation below would fail
		$self->_remove_network_containers($network, 1);
		$self->_remove_network($network, 1);

		my $cmd = "$container_engine network create $network";
		note("create $container_engine network:\n$cmd");

		system($cmd . ' 1>/dev/null') == 0
			or die "can't create $container_engine network";

		$cmd = "$container_engine network inspect $network";
		note("inspect $container_engine network:\n$cmd");

		system($cmd . ' 1>/dev/null') == 0
			or die "can't inspect $container_engine network";
	}

	return 1;
}

# under parallel load, the container engine may fail a command with
# transient errors, such as "disk I/O error: resource temporarily
# unavailable" in the podman database, hence retries
sub _retry_system {
	my ($cmd) = @_;

	for my $attempt (1 .. 3) {
		return 1 if system($cmd) == 0;

		return 0 if $attempt == 3;

		select undef, undef, undef, 1;
	}
}

sub start_containers {
	my ($self, $count, $labels) = @_;

	my $container_engine = $self->{container_engine};
	my $registry = $self->{registry};
	my @networks = @{ $self->{networks} };
	my $id = join('-', @networks);

	my $jobs = $ENV{TEST_ANGIE_DOCKER_JOBS} // 4;
	die 'invalid TEST_ANGIE_DOCKER_JOBS'
		unless $jobs =~ /^\d+$/ && $jobs > 0;

	# With rootless podman, networking of every container is set up by
	# pasta, which can abort with transient errors such as "netlink:
	# Unexpected sequence number" when many containers are started at
	# once, so containers are created and started by a few parallel
	# jobs, and failed commands are retried

	for (my $first = 1; $first <= $count; $first += $jobs) {
		my $last = $first + $jobs - 1;
		$last = $count if $last > $count;

		my @pids;
		for my $idx ($first .. $last) {
			my $container = "whoami-$id-$idx";

			# With Podman, containers need to be in bridge mode in order
			# to be subsequently connected to various networks.

			my $create_cmd = "$container_engine create $labels"
				. " --name $container --network bridge"
				. " $registry/traefik/whoami";

			my $start_cmd = "$container_engine start $container";

			note("create and start $container_engine container $container"
				. " ($idx of $count)");

			my $pid = fork();
			die "Unable to fork(): $!\n" unless defined $pid;

			if ($pid == 0) {
				_retry_system($create_cmd . ' 1>/dev/null')
					or _exit(1);

				foreach my $network (@networks) {
					my $connect_cmd = "$container_engine network connect"
						. " $network $container";

					_retry_system($connect_cmd . ' 1>/dev/null')
						or _exit(1);
				}

				_retry_system($start_cmd . ' 1>/dev/null')
					or _exit(2);

				_exit(0);
			}

			push @pids, [$pid, $container];
		}

		my (@broken, @stopped);
		foreach my $job (@pids) {
			my $waited = waitpid($job->[0], 0);

			die "waitpid($job->[0]) failed: $!\n" if $waited < 0;

			next if $? == 0;

			$? >> 8 == 2
				? push @stopped, $job->[1]
				: push @broken, $job->[1];
		}

		my ($broken_msg, $stopped_msg);

		$stopped_msg = "cannot start $container_engine container @stopped"
			if @stopped;

		if (@broken) {
			$broken_msg =
				"cannot create or connect $container_engine container @broken";
			$broken_msg .= '; ' . $stopped_msg if $stopped_msg;
		}

		$broken_msg  && die $broken_msg;
		$stopped_msg && die $stopped_msg;
	}
}

sub stop_containers {
	my ($self, $ignore_errors) = @_;

	my @networks = @{ $self->{networks} };

	foreach my $network (@networks) {
		$self->_remove_network_containers($network, $ignore_errors);
	}

	# remove stale containers not connected to any network
	my $filter = 'name=whoami-' . join('-', @networks) . '-';
	$self->_remove_containers($filter, $ignore_errors);
}

sub _remove_network_containers {
	my ($self, $network, $ignore_errors) = @_;
	$self->_remove_containers("network=$network", $ignore_errors);
}

sub _remove_containers {
	my ($self, $filter, $ignore_errors) = @_;

	my $container_engine = $self->{container_engine};
	my $list_containers_cmd = $container_engine
		. " ps -a -q --filter '$filter'";

	my $list = `$list_containers_cmd`;
	return if $? == 0 && $list eq '';

	# a container left frozen by a "pause" would never respond to any
	# signal, so containers are unpaused first; the command is expected
	# to fail for normally running containers, the result is ignored
	my $unpause_cmd = "$container_engine unpause \$($list_containers_cmd)";

	# "rm -f" kills and removes containers in one operation; this avoids
	# both the long default "stop" timeout and separate
	# "stop"/"kill"/"rm" passes
	my $remove_cmd = "$container_engine rm -f \$($list_containers_cmd)";
	note("remove $container_engine containers:\n$remove_cmd");

	my $error = '';
	for my $attempt (1 .. 3) {
		system($unpause_cmd . ' >/dev/null 2>&1');

		$error = `$remove_cmd 2>&1 1>/dev/null`;

		# the engine may fail to remove some containers with transient
		# errors such as "disk I/O error: resource temporarily
		# unavailable" in the podman database, and the listing is the
		# source of truth here, so removal is retried until the
		# containers are really gone

		my $list = `$list_containers_cmd`;
		return if $? == 0 && $list eq '';

		select undef, undef, undef, 1 if $attempt < 3;
	}

	my $msg = "cannot remove $container_engine containers: $error";
	$ignore_errors ? diag($msg) : die($msg);
}

sub _remove_network {
	my ($self, $network, $ignore_errors) = @_;

	my $container_engine = $self->{container_engine};

	return if `$container_engine network ls -q -f 'name=$network'` eq '';

	my $cmd = "$container_engine network rm $network";
	note("remove $container_engine network:\n$cmd");

	my $error = '';
	for (1 .. 5) {
		$error = `$cmd 2>&1 1>/dev/null`;
		return 1 if ($? >> 8) == 0;

		# endpoint release may lag behind container removal, in which
		# case the removal succeeds on a later attempt

		last unless $error =~ /has active endpoints/;

		$self->_disconnect_stale_endpoints($network);

		select undef, undef, undef, 1;
	}

	my $msg = "cannot remove $container_engine network $network: $error";
	$ignore_errors ? diag($msg) : die($msg);
}

sub _disconnect_stale_endpoints {
	my ($self, $network) = @_;

	my $container_engine = $self->{container_engine};

	my $list_endpoints_cmd = $container_engine
		. " network inspect $network"
		. q{ --format '{{range $k, $_ := .Containers}}{{$k}} {{end}}'};

	# the network may report endpoints unowned by any container, such
	# endpoints are left behind by libnetwork and can only be dropped
	# with a forced disconnect

	foreach my $endpoint (split ' ', `$list_endpoints_cmd`) {
		next unless `$container_engine ps -a -q --filter 'id=$endpoint'` eq '';

		my $cmd = "$container_engine network disconnect -f $network $endpoint";
		note("disconnect stale $container_engine endpoint:\n$cmd");

		system($cmd . ' >/dev/null 2>&1');
	}
}

sub pause_containers {
	my ($self, $cmd) = @_;

	my $container_engine = $self->{container_engine};

	foreach my $network (@{ $self->{networks} }) {
		my $pause_cmd = "$container_engine $cmd "
			. "\$($container_engine ps -a -q --filter 'network=$network')";
		note("$container_engine $cmd:\n$pause_cmd");

		if (system($pause_cmd . ' 1>/dev/null') != 0) {
			note(`$container_engine ps -a`);
			die "cannot $cmd $container_engine containers";
		}
	}
}

sub get_container_ips_per_network {
	my ($self, $network) = @_;

	my $container_engine = $self->{container_engine};

	my $cmd = "$container_engine inspect "
		. "\$($container_engine ps -a -q --filter 'network=$network') "
		. "--format '{{.NetworkSettings.Networks.$network.IPAddress}}'";
	note("get $container_engine container ips:\n$cmd");

	my @ips = split("\n", `$cmd`);

	return @ips;
}

sub get_container_networks {
	my $self = shift;

	my %networks;
	foreach my $network (@{ $self->{networks} }) {
		my @ips = get_container_ips_per_network($self, $network);

		$networks{$network} = \@ips;
	}

	return %networks;
}

sub DESTROY {
	my ($self) = @_;

	# cleanup commands must not affect the test exit code
	local $?;

	return unless $self->{_initialized};

	$self->stop_containers(1);

	foreach my $network (@{ $self->{networks} }) {
		$self->_remove_network($network, 1);
	}
}

1;
