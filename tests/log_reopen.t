#!/usr/bin/perl

# (C) 2026 Web Server LLC

# Tests for reopening log files.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Utils qw/wait_for/;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)
	->plan(4)
	->skip_api_check()
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  test  "$args:$status";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log   %%TESTDIR%%/test.log  test;
    }
}

EOF

my $d = $t->testdir();
my $pid;

$t->write_file('t', 'x');

$t->run();

$pid = $t->get_master_pid();

http_get('/t');

# what a rotation of logs does: the file is taken away, and USR1 of the master
# has the workers open a new one under the same name

rename "$d/test.log", "$d/test.log.1";

kill 'USR1', $pid;

# of the two telling that the logs are reopened, the master and the worker, it
# is the worker who writes this log: until it has opened a new file, a line of
# a request still goes to the file which was taken away

wait_for(
	sub {
		my @who = $t->read_file('error.log') =~ / (\d+)#\d+: reopening logs/gm;
		return grep { $_ != $pid } @who;
	},
	'new master pid appeared',
	0.5
);

http_get('/t?after');

$t->stop();

ok($t->grep_file('error.log', qr/reopening logs/), 'the logs were reopened');

is($t->read_file('test.log'), "after:200\n",
	'the new file got the lines written after the rotation');

is($t->read_file('test.log.1'), "-:200\n",
	'the file which was taken away stopped being written to');

###############################################################################
