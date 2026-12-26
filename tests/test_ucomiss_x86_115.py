import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class UcomissTests(unittest.TestCase):
    def test_decode_0f_2e_is_ucomiss_when_no_66_prefix(self):
        row = x86_115.decode(window([0x0F, 0x2E, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("ucomiss", 3, 4))
        # the 66-prefixed form stays the scalar double compare
        row = x86_115.decode(window([0x66, 0x0F, 0x2E, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("ucomisd", 4, 8))

    def test_memory_source_form_decodes_the_rip_relative_operand(self):
        # the site from the clap write_arg window: 0f 2e 05 00 00 00 00
        row = x86_115.decode(window([0x0F, 0x2E, 0x05, 0, 0, 0, 0]), 0)
        self.assertEqual((row.op, row.size, row.width), ("ucomiss", 7, 4))
        self.assertEqual(row.b[0], "m")

    def test_equal_sets_zf_and_clears_cf_and_pf(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(1.5) | (0x1234 << 32)
        machine.xmm[1] = f32(1.5)
        machine.step(x86_115.decode(window([0x0F, 0x2E, 0xC1]), 0))
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.pf)
        self.assertFalse(machine.of or machine.sf or machine.af)
        # only the low single lane is compared; the upper lanes are untouched
        self.assertEqual(machine.xmm[0], f32(1.5) | (0x1234 << 32))

    def test_less_sets_cf_and_greater_clears_both(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(1.0)
        machine.xmm[1] = f32(2.0)
        machine.step(x86_115.decode(window([0x0F, 0x2E, 0xC1]), 0))
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.pf)

        machine.xmm[0] = f32(3.0)
        machine.step(x86_115.decode(window([0x0F, 0x2E, 0xC1]), 0))
        self.assertFalse(machine.cf)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.pf)

    def test_unordered_sets_cf_zf_pf(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(float("nan"))
        machine.xmm[1] = f32(1.0)
        machine.step(x86_115.decode(window([0x0F, 0x2E, 0xC1]), 0))
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.pf)

        machine.xmm[0] = f32(1.0)
        machine.xmm[1] = f32(float("nan"))
        machine.step(x86_115.decode(window([0x0F, 0x2E, 0xC1]), 0))
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.pf)


if __name__ == "__main__":
    unittest.main()
