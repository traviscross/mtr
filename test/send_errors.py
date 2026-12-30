#!/usr/bin/env python3

'''Check errors while sending probes, with a packet-helper fixture.'''

import errno
import os
import subprocess
import sys
import tempfile
import unittest


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MTR = os.path.join(PROJECT_ROOT, 'mtr')

# Gives one answer per probe, and the last one for all later probes too.
HELPER = '''import sys
ANSWERS = %r
probes = 0
for line in sys.stdin:
    args = line.split()
    if args[1] == 'check-support':
        print(args[0] + ' feature-support support ok', flush=True)
    elif args[1] == 'send-probe':
        answer = ANSWERS[min(probes, len(ANSWERS) - 1)]
        probes += 1
        print(args[0], answer, flush=True)
'''
REPLY = 'reply ip-4 127.0.0.1 round-trip-time 1000'
NO_ADDRESS = 'address-not-available'
NO_BUFFERS = 'unexpected-error errno %d' % errno.ENOBUFS
OTHER_ERROR = 'unexpected-error errno %d' % errno.EACCES


class TestSendErrors(unittest.TestCase):
    def run_mtr(self, *answers):
        with tempfile.TemporaryDirectory() as d:
            helper = os.path.join(d, 'packet-helper')
            with open(helper, 'w') as f:
                f.write('#!' + sys.executable + '\n' + HELPER % (answers,))
            os.chmod(helper, 0o700)
            env = os.environ.copy()
            env.pop('MTR_OPTIONS', None)
            env['MTR_PACKET'] = helper
            return subprocess.run(
                [MTR, '-4', '--no-dns', '--raw', '-c', '4', '-m', '1',
                 '-G', '1', '127.0.0.1'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=30, env=env,
            )

    def check_lost(self, *answers):
        'All four probes count as sent, and those without a reply as lost'

        result = self.run_mtr(*answers, REPLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = [line.split()[0] for line in result.stdout.splitlines()]
        self.assertEqual(lines.count('x'), 4, result.stdout)
        self.assertEqual(lines.count('p'), 4 - len(answers) +
                         answers.count(REPLY), result.stdout)

    def check_exit(self, message, *answers):
        result = self.run_mtr(*answers)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_address_lost_while_running(self):
        self.check_lost(REPLY, NO_ADDRESS, NO_ADDRESS)

    def test_address_lost_after_unanswered_probe(self):
        self.check_lost('no-reply', NO_ADDRESS)

    def test_no_buffer_space_while_running(self):
        self.check_lost(REPLY, NO_BUFFERS)

    def test_address_missing_at_start(self):
        self.check_exit('Address not available', NO_ADDRESS, REPLY)

    def test_no_buffer_space_at_start(self):
        self.check_exit('Unexpected mtr-packet error', NO_BUFFERS, REPLY)

    def test_other_errors_while_running(self):
        self.check_exit('Unexpected mtr-packet error', REPLY, OTHER_ERROR)
        self.check_exit('permission denied', REPLY, 'permission-denied')


if __name__ == '__main__':
    unittest.main()
