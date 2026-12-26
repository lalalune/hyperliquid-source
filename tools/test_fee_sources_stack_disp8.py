#!/usr/bin/env python3
"""disp8 stack slots/fields are sign-extended: [rsp-8] is -8, not 248."""
import os, sys, unittest
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import fee_schedule_sources_static as mod

class StackDisp8(unittest.TestCase):
    def setUp(self):
        mod.code = lambda d, va, n: d[va:va+n]
    def test_store_negative_disp8(self):
        # f2 0f 11 44 24 f8 = movsd [rsp-8],xmm0
        data = bytes.fromhex('f20f114424f8') + b'\0' * 4
        self.assertEqual(mod.stack_store(data, 0), (0, -8))
    def test_load_negative_disp8(self):
        # f2 0f 10 44 24 f8 = movsd xmm0,[rsp-8]
        data = bytes.fromhex('f20f104424f8') + b'\0' * 4
        self.assertEqual(mod.stack_load_xmm0(data, 0), -8)
    def test_positive_disp8_unchanged(self):
        data = bytes.fromhex('f20f11442460') + b'\0' * 4
        self.assertEqual(mod.stack_store(data, 0), (0, 0x60))

if __name__ == '__main__':
    unittest.main()
