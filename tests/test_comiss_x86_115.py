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


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class ComissTests(unittest.TestCase):
    def test_decode_0f_2f_is_comiss_and_66_0f_2f_is_comisd(self):
        row = x86_115.decode(window([0x0F, 0x2F, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("comiss", 3, 4))
        row = x86_115.decode(window([0x66, 0x0F, 0x2F, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("comisd", 4, 8))

    def test_memory_source_form_is_a_single_lane_load(self):
        row = x86_115.decode(window([0x0F, 0x2F, 0x05, 0, 0, 0, 0]), 0)
        self.assertEqual((row.op, row.size, row.width), ("comiss", 7, 4))
        self.assertEqual(row.b[0], "m")
        row = x86_115.decode(window([0x66, 0x0F, 0x2F, 0x01]), 0)
        self.assertEqual((row.op, row.size, row.width), ("comisd", 4, 8))

    def test_comiss_compares_only_the_low_single_lane(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(1.5) | (0x1234 << 32)
        machine.xmm[1] = f32(1.5)
        machine.step(x86_115.decode(window([0x0F, 0x2F, 0xC1]), 0))
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.pf)
        self.assertFalse(machine.of or machine.sf or machine.af)
        self.assertEqual(machine.xmm[0], f32(1.5) | (0x1234 << 32))

    def test_comiss_less_and_greater(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(1.0)
        machine.xmm[1] = f32(2.0)
        machine.step(x86_115.decode(window([0x0F, 0x2F, 0xC1]), 0))
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.pf)

        machine.xmm[0] = f32(3.0)
        machine.step(x86_115.decode(window([0x0F, 0x2F, 0xC1]), 0))
        self.assertFalse(machine.cf)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.pf)

    def test_comiss_unordered_sets_cf_zf_pf(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(float("nan"))
        machine.xmm[1] = f32(1.0)
        machine.step(x86_115.decode(window([0x0F, 0x2F, 0xC1]), 0))
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.pf)

        machine.xmm[0] = f32(1.0)
        machine.xmm[1] = f32(float("nan"))
        machine.step(x86_115.decode(window([0x0F, 0x2F, 0xC1]), 0))
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.pf)

    def test_comisd_compares_the_full_double_lane(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f64(2.5) | (f32(1.0) << 64)
        machine.xmm[1] = f64(2.5)
        machine.step(x86_115.decode(window([0x66, 0x0F, 0x2F, 0xC1]), 0))
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.pf)

        machine.xmm[0] = f64(1.0)
        machine.xmm[1] = f64(2.0)
        machine.step(x86_115.decode(window([0x66, 0x0F, 0x2F, 0xC1]), 0))
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)


if __name__ == "__main__":
    unittest.main()
