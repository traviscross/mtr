'''
Tests requiring network emulation
'''

import os
import socket
import subprocess
import sys
import time
import unittest
import netem
from netem import Host, Link, Network, Rpfilter
from pathlib import Path
from typing import TypeVar, Type

# Allow imports from the parent directory
#
# This is not a "first-party" test since it is not
# cross-platform.

dir_path = Path(__file__).resolve().parent
sys.path.append(str(dir_path.parent))

import mtrpacket

NetworkDerivative = TypeVar('NetworkDerivative', bound=Network)

class MtrEmulatedPacketTest(mtrpacket.MtrPacketTest):
    '''Base class for network emulation packet tests.
    Ensures that the network is set up before executing any tests,
    and tears down the network after all tests have been executed.
    '''

    Net: NetworkDerivative
    net: Type[NetworkDerivative]

    @classmethod
    def setUpClass(cls):
        net = cls.Net()
        net.create()
        cls.net = net

        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        cls.net.destroy()
        super().tearDownClass()


class DualIntf(Network):
    '''
     DualIntf Topology: A network with two links
     useful for testing interface, route, or ip
     selection.

     HOST0                               HOST1
     ┌─────────┐ 172.30.1.0              ┌────────┐
     │ LINKA0  ├─────────────────────────┤ LINKA1 │
     │         │               172.30.1.1│        │
     │         │                         │        │
     │         │ 172.30.2.0              │        │
     │ LINKB0  ├─────────────────────────┤ LINKB1 │
     │         │               172.30.2.1│        │
     └─────────┘                         └────────┘
    '''

    def __init__(self):
        super().__init__()

        host0 = Host()
        host1 = Host()

        link_a = Link()
        link_a.connect(host0, host1)

        link_b = Link()
        link_b.connect(host0, host1)

        # Only respond to inbound traffic from the peer link
        host1.config_rpfiler(Rpfilter.STRICT, link_a)
        host1.config_rpfiler(Rpfilter.STRICT, link_b)

        host0.add_address('172.30.1.0/31', link_a)
        host1.add_address('172.30.1.1/31', link_a)

        host0.add_address('172.30.2.0/31', link_b)
        host1.add_address('172.30.2.1/31', link_b)

        host0.add_route('172.30.1.0/31', device=link_a, table=100)
        host0.add_rule(fwmark=100, table=100)

        self.host0 = host0
        self.host1 = host1

        self.link_a = link_a
        self.link_b = link_b

class DualIntfPacketTest(MtrEmulatedPacketTest):
    '''Test components that require a reproducible network topology'''

    Net = DualIntf

    def setUp(self):
        '''Enter the namespace for host0'''
        self.ns = DualIntfPacketTest.net.host0.netns()
        self.ns.enter()

        super().setUp()

    def tearDown(self):
        '''Exit the namespace for host0'''
        self.ns.exit()

        super().tearDown()

    def test_interface_binding(self):
        '''Test binding to a specific interface by sending a routable probe to an
        interface where the probe is not routable.'''

        # use link 'a'
        intf_a_h0 = self.net.host0.intf(self.net.link_a)

        # Expect a reply because 172.30.1.1 is on link 'a'
        self.write_command(f'14 send-probe ip-4 172.30.1.1 local-device {intf_a_h0.name} timeout 1')
        reply = self.parse_reply()
        self.assertEqual(reply.token, 14)
        self.assertEqual(reply.command_name, 'reply')
        self.assertEqual(reply.argument['ip-4'], '172.30.1.1')

        # Expect no reply because 172.30.2.1 is on link 'b'
        self.write_command(f'15 send-probe ip-4 172.30.2.1 local-device {intf_a_h0.name} timeout 1')
        reply = self.parse_reply()
        self.assertEqual(reply.token, 15)
        self.assertEqual(reply.command_name, 'no-reply')

    def test_packet_marking(self):
        '''Test if mtr-packet marks outbound packets.'''

        # Probes with mark '100' query a table that can only reach link 'a'

        # A probe destined for 172.30.1.1 on link 'a' should succeed
        self.write_command('16 send-probe ip-4 172.30.1.1 mark 100')
        reply = self.parse_reply()
        self.assertEqual(reply.token, 16)
        self.assertEqual(reply.command_name, 'reply')

        # A probe destined for 172.30.2.1 on link 'a' should not succeed
        self.write_command('17 send-probe ip-4 172.30.2.1 mark 100')
        reply = self.parse_reply()
        self.assertEqual(reply.token, 17)
        self.assertEqual(reply.command_name, 'no-reply')

    def test_source_address_selection(self):
        '''Test manual specification of a source address.'''

        # Send a probe to 172.30.1.1 via 172.30.1.0; host2 should respond
        self.write_command('18 send-probe ip-4 172.30.1.1 local-address 172.30.1.0')
        reply = self.parse_reply()
        self.assertEqual(reply.token, 18)
        self.assertEqual(reply.command_name, 'reply')

        # Send a probe to 172.30.2.1 via 172.30.1.0; host1 will not respond
        # because rp_filter is enabled and the probe is sent over link 'a'
        self.write_command('19 send-probe ip-4 172.30.2.1 local-address 172.30.1.0')
        reply = self.parse_reply()
        self.assertEqual(reply.token, 19)
        self.assertEqual(reply.command_name, 'no-reply')

class LinkLocal(Network):
    '''Two hosts on one link, with IPv6 link-local addresses only'''

    def __init__(self):
        super().__init__()

        host0 = Host()
        host1 = Host()

        link_a = Link()
        link_a.connect(host0, host1)

        host0.add_address('fe80::a0/64', link_a)
        host1.add_address('fe80::a1/64', link_a)

        self.host0 = host0
        self.host1 = host1

        self.link_a = link_a

class LinkLocalPacketTest(MtrEmulatedPacketTest):
    '''Test probes to an IPv6 link-local address, which is only valid
    together with an interface'''

    Net = LinkLocal

    @classmethod
    def setUpClass(cls):
        super().setUpClass()

        # An address can't be used until duplicate address detection is done
        for host in (cls.net.host0, cls.net.host1):
            with host.netns():
                cls.wait_for_addresses()

    @staticmethod
    def wait_for_addresses():
        for _ in range(100):
            reply = subprocess.run(
                [netem.find_ip_command(), '-6', 'addr', 'show', 'tentative'],
                stdout=subprocess.PIPE, check=True)
            if not reply.stdout:
                return
            time.sleep(0.1)

        raise RuntimeError('IPv6 addresses are still tentative')

    def setUp(self):
        '''Enter the namespace for host0'''
        self.ns = LinkLocalPacketTest.net.host0.netns()
        self.ns.enter()
        self.intf = self.net.host0.intf(self.net.link_a).name

        super().setUp()

    def tearDown(self):
        '''Exit the namespace for host0'''
        self.ns.exit()

        super().tearDown()

    def run_mtr(self, *args):
        # An installed mtr-packet would be found first
        env = {'MTR_PACKET': './mtr-packet', **os.environ}

        return subprocess.run(
            ['./mtr', '-6', '--report', '--report-cycles', '1', '--no-dns',
             '--gracetime', '1', *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=30, env=env)

    def test_probe(self):
        '''Test mtr-packet with the name and the index of the interface.'''

        index = socket.if_nametoindex(self.intf)

        for zone in (self.intf, index):
            for args in ('', ' protocol udp', ' protocol tcp',
                         f' local-ip-6 fe80::a0%{zone}'):
                with self.subTest(zone=zone, args=args):
                    self.write_command(
                        f'20 send-probe ip-6 fe80::a1%{zone}{args}')
                    reply = self.parse_reply()
                    self.assertEqual(reply.command_name, 'reply')
                    self.assertEqual(reply.argument['ip-6'], 'fe80::a1')

    def test_mtr(self):
        '''Test the ways to give mtr the interface.'''

        target = f'fe80::a1%{self.intf}'

        for args in ([target], ['--udp', target], ['--tcp', target],
                     ['--address', 'fe80::a0', target],
                     ['--interface', self.intf, 'fe80::a1']):
            with self.subTest(args=args):
                reply = self.run_mtr(*args)
                self.assertEqual(reply.returncode, 0, reply.stderr)
                self.assertEqual(reply.stderr, '')
                self.assertRegex(reply.stdout, r'1\.\|-- fe80::a1 +0\.00%')

    def test_mtr_without_interface(self):
        '''Test that mtr explains how to give the interface.'''

        reply = self.run_mtr('fe80::a1')
        self.assertNotEqual(reply.returncode, 0)
        self.assertIn('fe80::a1%<interface>', reply.stderr)

class ChangingAddress(Network):
    '''Two hosts on one link, where host0 gets another address'''

    def __init__(self):
        super().__init__()

        host0 = Host()
        host1 = Host()

        link_a = Link()
        link_a.connect(host0, host1)

        host0.add_address('172.30.3.2/24', link_a)
        host1.add_address('172.30.3.1/24', link_a)

        self.host0 = host0
        self.host1 = host1

        self.link_a = link_a

class ChangingAddressTest(unittest.TestCase):
    '''Test a network which goes away and comes back with another
    address while mtr is running'''

    def test_mtr(self):
        env = {'MTR_PACKET': './mtr-packet', **os.environ}

        for args in ([], ['--udp'], ['--tcp']):
            with self.subTest(args=args), ChangingAddress() as net, \
                    net.host0.netns():
                self.check_mtr(net.host0.intf(net.link_a).name, args, env)

    def check_mtr(self, intf, args, env):
        def change_address(action, address):
            subprocess.run([netem.find_ip_command(), 'addr', action,
                            address, 'dev', intf], check=True)

        with subprocess.Popen(
                ['./mtr', '-4', '--raw', '--report-cycles', '6', '--no-dns',
                 '--max-ttl', '1', '--gracetime', '1', *args, '172.30.3.1'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, env=env) as mtr:
            # The first probe is answered, the next one can't be sent
            for line in mtr.stdout:
                if line.startswith('p '):
                    break
            change_address('del', '172.30.3.2/24')
            for line in mtr.stdout:
                if line.startswith('x '):
                    break
            change_address('add', '172.30.3.3/24')
            output, errors = mtr.communicate(timeout=30)

        self.assertEqual(mtr.returncode, 0, errors)
        self.assertIn('\np ', output)

if __name__ == '__main__':
    supported, err = netem.supported()

    if not supported:
        print(err, file=sys.stderr)
        sys.exit(1)

    unittest.main()
