#!/usr/bin/env python3

'''Exercise the parsing of mtr's numeric options.'''

import os
import subprocess
import unittest


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MTR = os.path.join(PROJECT_ROOT, 'mtr')


class TestNumericOptions(unittest.TestCase):
    def run_mtr(self, *args):
        env = os.environ.copy()
        env.pop('MTR_OPTIONS', None)
        # -v prints the version and exits once the options are parsed
        return subprocess.run(
            [MTR, *args, '-v'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=10, env=env,
        )

    def test_in_range(self):
        for args in (['-B', '255'], ['-P', '81'], ['-c', '2']):
            with self.subTest(args=args):
                reply = self.run_mtr(*args)
                self.assertEqual(reply.returncode, 0, reply.stderr)

    def test_too_large_for_int(self):
        # 2^32, 2^32 + 81 and 2^32 + 2 must not be read as 0, 81 and 2
        for args in (['-B', '4294967296'], ['-P', '4294967377'],
                     ['-c', '4294967298']):
            with self.subTest(args=args):
                reply = self.run_mtr(*args)
                self.assertNotEqual(reply.returncode, 0, reply.stdout)
                self.assertIn("invalid argument: '%s'" % args[1],
                              reply.stderr)


if __name__ == '__main__':
    unittest.main()
