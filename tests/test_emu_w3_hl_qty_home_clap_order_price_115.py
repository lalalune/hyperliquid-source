import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
import order_price_shape_115  # noqa: E402

MOD_MAP = {'hl_quantities_ring_map_115': hl_quantities_ring_map_115, 'hl_storage_owned_home_path_115': hl_storage_owned_home_path_115, 'node_runtime_clap_arg_display_115': node_runtime_clap_arg_display_115, 'order_price_shape_115': order_price_shape_115}


def _reader(raw):
    buf = bytes(raw) + b"\x90" * 16
    return lambda va, n: buf[va - 0x1000:va - 0x1000 + n]


class TestX86EmulatorFixes(unittest.TestCase):
    def test_66_f2_0f_scalar_arith_precedence(self):
        for name, (op_byte, want_op) in {'hl_quantities_ring_map_115': (88, 'addsd'), 'hl_storage_owned_home_path_115': (88, 'addsd'), 'node_runtime_clap_arg_display_115': (88, 'addsd'), 'order_price_shape_115': (88, 'addsd')}.items():
            mod = MOD_MAP[name]
            row = mod.decode(_reader(bytes([0x66, 0xF2, 0x0F, op_byte, 0xC1])), 0x1000)
            self.assertEqual(row.op, want_op, name)
            self.assertEqual(row.width, 8, name)

    def test_66_f2_0f_70_pshuflw_precedence(self):
        for name in ('hl_quantities_ring_map_115', 'hl_storage_owned_home_path_115', 'node_runtime_clap_arg_display_115', 'order_price_shape_115'):
            mod = MOD_MAP[name]
            row = mod.decode(_reader(b"\x66\xf2\x0f\x70\xc1\x1b"), 0x1000)
            self.assertEqual(row.op, "pshuflw", name)
            self.assertEqual(row.target, 0x1B, name)
            self.assertEqual(row.width, 16, name)

    def test_66_f3_0f_7e_movq_precedence(self):
        for name in ('hl_quantities_ring_map_115', 'hl_storage_owned_home_path_115', 'node_runtime_clap_arg_display_115', 'order_price_shape_115'):
            mod = MOD_MAP[name]
            row = mod.decode(_reader(b"\x66\xf3\x0f\x7e\xc1"), 0x1000)
            self.assertEqual(row.op, "movq", name)
            self.assertEqual(row.a, ("x", 0), name)
            self.assertEqual(row.b, ("x", 1), name)
            self.assertEqual(row.width, 8, name)

    def test_f6_f7_slash1_test_alias(self):
        for name in ('hl_quantities_ring_map_115', 'hl_storage_owned_home_path_115', 'node_runtime_clap_arg_display_115', 'order_price_shape_115'):
            mod = MOD_MAP[name]
            row8 = mod.decode(_reader(b"\xf6\xc8\x5a"), 0x1000)
            self.assertEqual(row8.op, "test", name)
            self.assertEqual(row8.width, 1, name)
            self.assertEqual(row8.b, ("i", 0x5A), name)
            row32 = mod.decode(_reader(b"\xf7\xc8\x78\x56\x34\x12"), 0x1000)
            self.assertEqual(row32.op, "test", name)
            self.assertEqual(row32.width, 4, name)
            self.assertEqual(row32.b, ("i", 0x12345678), name)

    def test_bsr_zero_and_nonzero(self):
        for name in ('hl_quantities_ring_map_115', 'hl_storage_owned_home_path_115', 'node_runtime_clap_arg_display_115'):
            mod = MOD_MAP[name]
            row = mod.decode(_reader(b"\x48\x0f\xbd\xc1"), 0x1000)
            self.assertEqual(row.op, "bsr", name)
            m = mod.Machine.__new__(mod.Machine)
            m.intercepts = {}
            m.regs = [0] * 16
            m.regs[0] = 0x1122334455667788
            m.regs[1] = 0
            m.zf = False
            m.step(row)
            self.assertTrue(m.zf, name)
            self.assertEqual(m.regs[0], 0x1122334455667788, name)
            m.regs[1] = 0x80
            m.zf = True
            m.step(row)
            self.assertFalse(m.zf, name)
            self.assertEqual(m.regs[0], 7, name)

    def test_bsf_zero_and_nonzero(self):
        for name in ('hl_quantities_ring_map_115', 'hl_storage_owned_home_path_115', 'node_runtime_clap_arg_display_115', 'order_price_shape_115'):
            mod = MOD_MAP[name]
            row = mod.decode(_reader(b"\x48\x0f\xbc\xc1"), 0x1000)
            self.assertEqual(row.op, "bsf", name)
            m = mod.Machine.__new__(mod.Machine)
            m.intercepts = {}
            m.regs = [0] * 16
            m.regs[0] = 0x1122334455667788
            m.regs[1] = 0
            m.zf = False
            m.step(row)
            self.assertTrue(m.zf, name)
            self.assertEqual(m.regs[0], 0x1122334455667788, name)
            m.regs[1] = 0x40
            m.zf = True
            m.step(row)
            self.assertFalse(m.zf, name)
            self.assertEqual(m.regs[0], 6, name)

if __name__ == "__main__":
    unittest.main()
