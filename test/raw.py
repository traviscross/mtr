#!/usr/bin/env python3

'''Check mtr's raw output with a packet-helper fixture.'''

import os
import subprocess
import sys
import tempfile
import unittest


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MTR = os.path.join(PROJECT_ROOT, 'mtr')


class TestRawOutput(unittest.TestCase):
    def test_host_reported_once(self):
        with tempfile.TemporaryDirectory() as d:
            helper = os.path.join(d, 'packet-helper')
            with open(helper, 'w') as f:
                f.write('#!' + sys.executable + '\n' + '''import sys
for line in sys.stdin:
    args = line.split()
    if args[1] == 'check-support':
        print(args[0] + ' feature-support support ok', flush=True)
    elif args[1] == 'send-probe':
        address = args[args.index('ip-4') + 1]
        print(args[0] + ' reply ip-4 ' + address +
              ' round-trip-time 1000', flush=True)
''')
            os.chmod(helper, 0o700)
            env = os.environ.copy()
            env.pop('MTR_OPTIONS', None)
            env['MTR_PACKET'] = helper
            reply = subprocess.run(
                [MTR, '-4', '--raw', '--report-cycles', '1', '--no-dns',
                 '-m', '1', '127.0.0.1'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=10, env=env,
            )
            self.assertEqual(reply.returncode, 0, reply.stderr)
            self.assertEqual(reply.stderr, '')
            lines = reply.stdout.splitlines()
            self.assertIn('h 0 127.0.0.1', lines)
            self.assertEqual(lines.count('h 0 127.0.0.1'), 1, reply.stdout)


if __name__ == '__main__':
    unittest.main()
