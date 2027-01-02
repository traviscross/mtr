#!/usr/bin/env python3

'''Test that raw sender sockets are bound without a port number.'''

import os
import socket
import subprocess
import sys
import tempfile
import unittest


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(PROJECT_ROOT, 'mtr-packet')

# FreeBSD rejects bind() on a raw socket when sin_port is not zero.  Simulate
# that failure on Linux so the regular test suite covers the probe path.
SHIM = r'''
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    int type = 0;
    socklen_t type_len = sizeof(type);

    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len) == 0 &&
        type == SOCK_RAW) {
        uint16_t port = 0;

        if (addr && addr->sa_family == AF_INET &&
            len >= sizeof(struct sockaddr_in))
            port = ((const struct sockaddr_in *) addr)->sin_port;
        else if (addr && addr->sa_family == AF_INET6 &&
                 len >= sizeof(struct sockaddr_in6))
            port = ((const struct sockaddr_in6 *) addr)->sin6_port;

        if (port != 0) {
            errno = EADDRNOTAVAIL;
            return -1;
        }
    }

    return (int) syscall(SYS_bind, fd, addr, len);
}
'''


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux only')
class TestRawBindPort(unittest.TestCase):
    def test_udp_source_port(self):
        'Test UDP probes with a fixed source port on raw sockets'

        try:
            probe_socket = socket.socket(
                socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
            probe_socket.close()
        except OSError:
            self.skipTest('raw sockets are not available')

        compiler = os.environ.get('CC', 'cc')
        with tempfile.TemporaryDirectory() as d:
            source = os.path.join(d, 'shim.c')
            library = os.path.join(d, 'shim.so')
            with open(source, 'w') as f:
                f.write(SHIM)
            try:
                subprocess.run(
                    [compiler, '-shared', '-fPIC', '-o', library, source],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    check=True,
                )
            except (OSError, subprocess.CalledProcessError):
                self.skipTest('cannot build preload shim')

            env = os.environ.copy()
            env['LD_PRELOAD'] = library
            result = subprocess.run(
                [PACKET],
                input='1 send-probe ip-4 127.0.0.1 protocol udp '
                      'port 54321 local-port 40000 timeout 2\n',
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=10, env=env,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(
            result.stdout.startswith('1 reply ip-4 127.0.0.1 '),
            result.stdout,
        )


if __name__ == '__main__':
    unittest.main()
