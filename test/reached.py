#!/usr/bin/env python3

'''Check where the hop list ends, with a packet-helper fixture.'''

import os
import subprocess
import sys
import tempfile
import unittest


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MTR = os.path.join(PROJECT_ROOT, 'mtr')

# Gives the answers hop by hop, and the last one for all later hops too.
# A hop marked 'once' answers only its first probe.
HELPER = '''import sys
ANSWERS = %r
seen = set()
for line in sys.stdin:
    args = line.split()
    if args[1] == 'check-support':
        print(args[0] + ' feature-support support ok', flush=True)
    elif args[1] == 'send-probe':
        ttl = int(args[args.index('ttl') + 1])
        answer, address, *once = ANSWERS[min(ttl, len(ANSWERS)) - 1]
        if once and ttl in seen:
            continue
        seen.add(ttl)
        print(args[0], answer, 'ip-4', address, 'round-trip-time 1000',
              flush=True)
'''
ROUTER = ('ttl-expired', '127.0.0.2')
REJECTED = ('reply', '127.0.0.2')
OTHER_ADDRESS = ('reply', '127.0.0.3')
REJECTED_ONCE = ('reply', '127.0.0.3', 'once')
TARGET = ('reply', '127.0.0.1')


class TestReached(unittest.TestCase):
    def run_mtr(self, answers, *options):
        with tempfile.TemporaryDirectory() as d:
            helper = os.path.join(d, 'packet-helper')
            with open(helper, 'w') as f:
                f.write('#!' + sys.executable + '\n' + HELPER % (answers,))
            os.chmod(helper, 0o700)
            env = os.environ.copy()
            env.pop('MTR_OPTIONS', None)
            env['MTR_PACKET'] = helper
            reply = subprocess.run(
                [MTR, '-4', '--no-dns', '-c', '2', '-m', '5', '-G', '1',
                 *options, '127.0.0.1'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=30, env=env,
            )
        self.assertEqual(reply.returncode, 0, reply.stderr)
        return reply.stdout

    def check_hops(self, count, answers, *options):
        report = self.run_mtr(answers, '--report', *options)
        self.assertEqual(report.count('|--'), count, report)

    def test_reply_from_another_address(self):
        self.check_hops(2, [ROUTER, OTHER_ADDRESS])

    def test_last_round_ends_at_the_target(self):
        raw = self.run_mtr([ROUTER, OTHER_ADDRESS], '--raw')
        sent = [line for line in raw.splitlines() if line.startswith('x ')]
        self.assertEqual(sent[-1].split()[1], '1', raw)

    def test_due_ttl(self):
        self.check_hops(4, [ROUTER, OTHER_ADDRESS], '-D', '4')

    def test_rejected_probe(self):
        self.check_hops(3, [ROUTER, REJECTED, OTHER_ADDRESS])

    def test_rejected_probe_by_silent_firewall(self):
        self.check_hops(3, [ROUTER, OTHER_ADDRESS, TARGET])

    def test_silent_hop_after_rejected_probe(self):
        self.check_hops(4, [ROUTER, REJECTED_ONCE, ROUTER, TARGET], '-c', '3')

    def test_rejected_udp_probe(self):
        self.check_hops(3, [ROUTER, OTHER_ADDRESS, TARGET], '--udp')


if __name__ == '__main__':
    unittest.main()
