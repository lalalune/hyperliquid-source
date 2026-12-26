#!/usr/bin/env python3
"""rbx_load must sign-extend a disp8: mov rax,[rbx-8] is field -8, not +248."""
import os, sys, unittest
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import fee_schedule_finite_static as mod

class RbxLoadDisp8(unittest.TestCase):
    def test_negative_disp8(self):
        # 48 8b 43 f8 = mov rax,[rbx-8]
        data = bytes.fromhex('488b43f8') + b'\0' * 4
        mod.code = lambda d, va, n: d[va:va+n]
        self.assertEqual(mod.rbx_load(data, 0), -8)
    def test_positive_disp8_unchanged(self):
        data = bytes.fromhex('488b4360') + b'\0' * 4
        mod.code = lambda d, va, n: d[va:va+n]
        self.assertEqual(mod.rbx_load(data, 0), 0x60)

if __name__ == '__main__':
    unittest.main()
