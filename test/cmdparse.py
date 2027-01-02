#!/usr/bin/env python
#
#   mtr  --  a network diagnostic tool
#   Copyright (C) 2016  Matt Kimball
#
#   This program is free software; you can redistribute it and/or modify
#   it under the terms of the GNU General Public License version 2 as
#   published by the Free Software Foundation.
#
#   This program is distributed in the hope that it will be useful,
#   but WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#   GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public License along
#   with this program; if not, write to the Free Software Foundation, Inc.,
#   51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
#

'''Test mtr and mtr-packet command parsing.'''


import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import mtrpacket


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MTR = os.path.join(PROJECT_ROOT, 'mtr')


class TestMtrCommandParse(unittest.TestCase):
    '''Test cases with malformed mtr command-line arguments.'''

    def run_mtr(self, *args, **kwargs):
        env = kwargs.get('env')
        return subprocess.run(
            [MTR] + list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            universal_newlines=True,
        )

    def run_mtr_detached(self, *args):
        return subprocess.run(
            [MTR] + list(args),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            universal_newlines=True,
        )

    def test_first_ttl_cannot_exceed_max_ttl(self):
        'Test that conflicting first/max TTL options fail fast.'

        reply = self.run_mtr('--first-ttl', '91', '--max-ttl', '90')

        self.assertNotEqual(reply.returncode, 0)
        self.assertIn(
            'firstTTL(91) cannot be larger than maxTTL(90)',
            reply.stderr,
        )

    def test_first_ttl_can_equal_max_ttl(self):
        'Test that a single requested TTL depth remains valid.'

        reply = self.run_mtr(
            '--report',
            '--report-cycles',
            '1',
            '--no-dns',
            '--first-ttl',
            '91',
            '--max-ttl',
            '91',
            '127.0.0.1',
        )

        self.assertEqual(reply.returncode, 0)
        self.assertEqual(reply.stderr, '')

    def test_address_family_matches_source_address(self):
        '''Test that -a selects the matching address family for a
        hostname with both IPv4 and IPv6 addresses.'''

        addresses = socket.getaddrinfo(
            'localhost', None, 0, socket.SOCK_DGRAM)
        families = {address[0] for address in addresses}
        if not {socket.AF_INET, socket.AF_INET6} <= families:
            self.skipTest('localhost does not resolve to IPv4 and IPv6')

        first_family = addresses[0][0]
        if first_family == socket.AF_INET:
            local_address, expected, target_family = (
                '::1', '::1', 'ip-6')
            if 'ipv6     yes' not in self.run_mtr(
                    '--version', '--version').stdout:
                self.skipTest('IPv6 support is not built in')
        else:
            local_address, expected, target_family = (
                '127.0.0.1', '127.0.0.1', 'ip-4')

        with tempfile.TemporaryDirectory() as d:
            helper = os.path.join(d, 'packet-helper')
            with open(helper, 'w') as f:
                f.write('#!' + sys.executable + '\n' + '''import sys
TARGET_FAMILY = %r
for line in sys.stdin:
    args = line.split()
    if args[1] == 'check-support':
        print(args[0] + ' feature-support support ok', flush=True)
    elif args[1] == 'send-probe':
        address = args[args.index(TARGET_FAMILY) + 1]
        print(args[0] + ' reply ' + TARGET_FAMILY + ' ' + address +
              ' round-trip-time 1000', flush=True)
''' % (target_family,))
            os.chmod(helper, 0o700)
            env = os.environ.copy()
            env.pop('MTR_OPTIONS', None)
            env['MTR_PACKET'] = helper
            reply = subprocess.run(
                [MTR, '--report', '--no-dns', '--report-cycles', '1',
                 '--max-ttl', '1', '--gracetime', '0.01',
                 '-a', local_address, 'localhost'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=10, env=env,
            )

        self.assertEqual(reply.returncode, 0, reply.stderr)
        self.assertEqual(reply.stderr, '')
        self.assertIn(expected, reply.stdout)

    def test_port_with_icmp_fails_flag(self):
        'Test that specifying -P with default ICMP protocol fails.'

        reply = self.run_mtr('-P', '80', '127.0.0.1')

        self.assertNotEqual(reply.returncode, 0)
        self.assertIn('port number specified (-P)', reply.stderr)
        self.assertIn('protocol is ICMP', reply.stderr)

    def test_report_loss_uses_two_decimal_places(self):
        'Test report mode preserves fine-grained loss percentage precision.'

        reply = self.run_mtr(
            '--report',
            '--report-cycles',
            '1',
            '--no-dns',
            '127.0.0.1',
        )

        self.assertEqual(reply.returncode, 0)
        self.assertEqual(reply.stderr, '')
        self.assertIn('Loss%', reply.stdout)
        self.assertIn('0.00%', reply.stdout)

    def test_split_exits_with_closed_stdin(self):
        'Test split mode exits when stdin is /dev/null.'

        reply = self.run_mtr_detached(
            '--split',
            '--report-cycles',
            '1',
            '--no-dns',
            '127.0.0.1',
        )

        self.assertEqual(reply.returncode, 0)

    def test_mtr_options_preserves_quoted_order_spaces(self):
        'Test that quoted MTR_OPTIONS values can contain order separators.'

        env = os.environ.copy()
        env['MTR_OPTIONS'] = '--order "SRDL NBAGVW JMXI"'

        reply = self.run_mtr(
            '--report',
            '--report-cycles',
            '1',
            '--no-dns',
            '127.0.0.1',
            env=env,
        )

        self.assertEqual(reply.returncode, 0)
        self.assertEqual(reply.stderr, '')
        self.assertIn('Drop', reply.stdout)
        self.assertIn('Jint', reply.stdout)

    def test_help_lists_report_on_exit(self):
        'Test that the curses exit snapshot option remains advertised.'

        reply = self.run_mtr('--help')

        self.assertEqual(reply.returncode, 0)
        self.assertIn('--report-on-exit', reply.stdout)

    def test_bad_host_fails_in_output_modes(self):
        'Test failed host resolution exits non-zero in output modes.'

        modes = [
            '--csv',
            '--raw',
            '--report',
            '--xml',
        ]

        reply = self.run_mtr('--help')
        if '--json' in reply.stdout:
            modes.append('--json')

        for mode in modes:
            reply = self.run_mtr(
                mode,
                '--report-cycles',
                '1',
                'nonexistent.invalid',
            )

            self.assertNotEqual(reply.returncode, 0)
            self.assertIn('Failed to resolve host', reply.stderr)

    def test_ipinfo_accepts_multiple_fields(self):
        'Test parsing a comma-separated ipinfo field list.'

        reply = self.run_mtr('--help')
        if '--ipinfo' not in reply.stdout:
            self.skipTest('No ipinfo support')

        reply = self.run_mtr('--ipinfo', '0,1', '--help')

        self.assertEqual(reply.returncode, 0)
        self.assertEqual(reply.stderr, '')

    def test_ipinfo_rejects_bad_field_list(self):
        'Test malformed comma-separated ipinfo field lists.'

        reply = self.run_mtr('--help')
        if '--ipinfo' not in reply.stdout:
            self.skipTest('No ipinfo support')

        for fields in ('0,,1', '0,5', '0,x'):
            reply = self.run_mtr('--ipinfo', fields, '--help')

            self.assertNotEqual(reply.returncode, 0)
            self.assertIn('ipinfo', reply.stderr)

    def test_port_with_tcp_succeeds_flag(self):
        'Test that specifying -P with -T (TCP) succeeds.'

        reply = self.run_mtr(
            '--report',
            '--report-cycles',
            '1',
            '--no-dns',
            '--tcp',
            '-P',
            '80',
            '127.0.0.1',
        )

        self.assertEqual(reply.returncode, 0)

    def test_port_with_udp_succeeds_flag(self):
        'Test that specifying -P with -u (UDP) succeeds.'

        reply = self.run_mtr(
            '--report',
            '--report-cycles',
            '1',
            '--no-dns',
            '--udp',
            '-P',
            '53',
            '127.0.0.1',
        )

        self.assertEqual(reply.returncode, 0)

    def test_port_with_tcp_succeeds_hostname(self):
        'Test that specifying hostname:port with -T (TCP) succeeds.'

        reply = self.run_mtr(
            '--report',
            '--report-cycles',
            '1',
            '--no-dns',
            '--tcp',
            '127.0.0.1:80',
        )

        self.assertEqual(reply.returncode, 0)


class TestCommandParse(mtrpacket.MtrPacketTest):
    '''Test cases with malformed commands and version checks'''

    def test_unknown_command(self):
        'Test sending a command unknown to mtr-packet'

        self.write_command('13 argle-bargle')
        self.assertEqual(self.read_reply(), '13 unknown-command')

    def test_malformed_command(self):
        'Test sending a malformed command request to mtr-packet'

        self.write_command('malformed')
        self.assertEqual(self.read_reply(), '0 command-parse-error')

    def test_exit_on_stdin_closed(self):
        '''Test that the packet process terminates after stdin is closed

        Test that, when outstanding requests are complete, the process
        terminates following stdin being closed.'''

        self.write_command('15 send-probe ip-4 8.8.254.254 timeout 1')
        self.packet_process.stdin.close()
        time.sleep(2)
        self.read_reply()
        exit_code = self.packet_process.poll()
        self.assertIsNotNone(exit_code)

    def test_invalid_argument(self):
        'Test sending invalid arguments with probe requests'

        bad_commands = [
            '22 send-probe',
            '23 send-probe ip-4 str-value',
            '24 send-probe ip-4 8.8.8.8 timeout str-value',
            '25 send-probe ip-4 8.8.8.8 ttl str-value',
            '26 send-probe ip-6 fe80::1%',
            '27 send-probe ip-6 fe80::1%0',
            '28 send-probe ip-6 fe80::1%4294967297',
            '29 send-probe ip-6 fe80::1%no-such-interface',
        ]

        for cmd in bad_commands:
            self.write_command(cmd)
            reply = self.parse_reply()
            self.assertEqual(reply.command_name, 'invalid-argument')

    def test_versioning(self):
        'Test version checks and feature support checks'

        feature_tests = [
            ('31 check-support feature ip-4', 'ok'),
            ('32 check-support feature send-probe', 'ok'),
            ('33 check-support feature bogus-feature', 'no')
        ]

        self.write_command('30 check-support feature version')
        reply = self.parse_reply()
        self.assertEqual(reply.token, 30)
        self.assertEqual(reply.command_name, 'feature-support')
        self.assertIn('support', reply.argument)

        for (request, expected) in feature_tests:
            self.write_command(request)
            reply = self.parse_reply()
            self.assertEqual(reply.command_name, 'feature-support')
            self.assertIn('support', reply.argument)
            self.assertEqual(reply.argument['support'], expected)

    def test_command_overflow(self):
        'Test overflowing the incoming command buffer'

        big_buffer = 'x' * (64 * 1024)
        self.write_command(big_buffer)

        reply = self.read_reply()
        self.assertEqual(reply, '0 command-buffer-overflow')


if __name__ == '__main__':
    mtrpacket.check_running_as_root()
    unittest.main()
