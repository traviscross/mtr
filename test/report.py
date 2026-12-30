#!/usr/bin/env python3

'''Check the hosts and MPLS labels in mtr's report with a packet-helper
fixture.'''

import os
import subprocess
import sys
import tempfile
import unittest


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MTR = os.path.join(PROJECT_ROOT, 'mtr')

#  The first hop answers from the listed routers in turn, each with its own
#  MPLS label.  Every later hop is the destination.
HELPER = '''import sys
routers = %r
count = 0
for line in sys.stdin:
    args = line.split()
    if args[1] == 'check-support':
        print(args[0] + ' feature-support support ok', flush=True)
    elif args[1] == 'send-probe':
        if args[args.index('ttl') + 1] == '1':
            address, label = routers[count %% len(routers)]
            count += 1
            print('%%s ttl-expired ip-4 %%s round-trip-time 1000 mpls %%d,0,1,1'
                  %% (args[0], address, label), flush=True)
        else:
            print(args[0] + ' reply ip-4 127.0.0.1 round-trip-time 1000',
                  flush=True)
'''


class TestReport(unittest.TestCase):
    def first_hop(self, routers, *options):
        'Return the first hop of a report, as lists of words'

        with tempfile.TemporaryDirectory() as d:
            helper = os.path.join(d, 'packet-helper')
            with open(helper, 'w') as f:
                f.write('#!' + sys.executable + '\n' + HELPER % (routers,))
            os.chmod(helper, 0o700)
            env = os.environ.copy()
            env.pop('MTR_OPTIONS', None)
            env['MTR_PACKET'] = helper
            #  Keep --aslookup from waiting long for a nameserver
            env['RES_OPTIONS'] = 'timeout:1 attempts:1'
            reply = subprocess.run(
                [MTR, '-4', '--report', '--no-dns', '-c', str(len(routers)),
                 '-i', '0.1', '-G', '0.01', *options, '127.0.0.1'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=10, env=env,
            )
        self.assertEqual(reply.returncode, 0, reply.stderr)

        lines = [line.split() for line in reply.stdout.splitlines()]
        start = next(i for i, x in enumerate(lines) if x[0].startswith('1.'))
        end = next(i for i, x in enumerate(lines) if x[0].startswith('2.'))
        return lines[start:end]

    def test_mpls_single_path(self):
        'Test --mpls shows the labels of a hop with one router'

        hop = self.first_hop([('192.0.2.1', 101)], '--mpls')
        self.assertEqual(hop[0][1], '192.0.2.1')
        self.assertEqual(hop[1:], ['[MPLS: Lbl 101 TC 0 S 1 TTL 1]'.split()])

    def test_mpls_multipath(self):
        'Test each label follows the router that sent it'

        hop = self.first_hop([('192.0.2.1', 101), ('192.0.2.2', 102)],
                             '--mpls')
        self.assertEqual(hop[0][1], '192.0.2.2')
        self.assertEqual(hop[1:], [
            '[MPLS: Lbl 102 TC 0 S 1 TTL 1]'.split(),
            ['192.0.2.1'],
            '[MPLS: Lbl 101 TC 0 S 1 TTL 1]'.split(),
        ])

    def test_no_mpls(self):
        'Test labels are left out unless requested'

        hop = self.first_hop([('192.0.2.1', 101), ('192.0.2.2', 102)])
        self.assertEqual(hop[1:], [['192.0.2.1']])

    def test_ipinfo_multipath(self):
        'Test IP information does not repeat the other routers of a hop'

        usage = subprocess.run([MTR, '--help'], stdout=subprocess.PIPE,
                               universal_newlines=True, timeout=10).stdout
        if '--aslookup' not in usage:
            self.skipTest('mtr was built without IP information')

        hop = self.first_hop([('192.0.2.1', 101), ('192.0.2.2', 102)],
                             '--aslookup')
        self.assertEqual([line[-1] for line in hop[1:]], ['192.0.2.1'])


if __name__ == '__main__':
    unittest.main()
