import math
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import amount_wrappers_115 as amount  # noqa: E402
import bootstrap_range_115 as bootstrap  # noqa: E402

MODULES = (amount, bootstrap)


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    image = types.SimpleNamespace(data=bytes(data))
    module.cpu.Machine.__init__(m, image)
    return m


def insn(rep=0xF2, wide16=False, rex=0):
    return types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=5)


class MinsdMaxsdTests(unittest.TestCase):
    """F2 0F 5D minsd / F2 0F 5F maxsd in both evaluators.

    Neither decoder modelled them: both tools run on the shared
    decimal_scaled_u64 evaluator, whose two_byte() has no 0F 5D/5F
    case, so minsd/maxsd fell through to its "not modelled" failure.
    """

    def run_sse(self, module, m, two, **kw):
        return m.sse(insn(**kw), two, m.image.data)

    def test_minsd_register_low_lane_high_preserved(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                m.xmm[1] = struct.pack("<dd", 4.0, 7.0)
                self.assertTrue(self.run_sse(module, m, 0x5D))
                self.assertEqual(struct.unpack("<dd", m.xmm[0]), (2.5, 9.0))
                m.xmm[1] = struct.pack("<dd", -1.0, 7.0)
                self.assertTrue(self.run_sse(module, m, 0x5D))
                self.assertEqual(struct.unpack("<dd", m.xmm[0]), (-1.0, 9.0))
                self.assertEqual(m.pc, 0x1005)

    def test_maxsd_register_low_lane_high_preserved(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                m.xmm[1] = struct.pack("<dd", 4.0, 7.0)
                self.assertTrue(self.run_sse(module, m, 0x5F))
                self.assertEqual(struct.unpack("<dd", m.xmm[0]), (4.0, 9.0))
                m.xmm[1] = struct.pack("<dd", -1.0, 7.0)
                self.assertTrue(self.run_sse(module, m, 0x5F))
                self.assertEqual(struct.unpack("<dd", m.xmm[0]), (4.0, 9.0))

    def test_memory_source(self):
        for module in MODULES:
            for two, want in ((0x5D, 1.5), (0x5F, 2.5)):
                with self.subTest(module=module.__name__, two=two):
                    m = machine(module, modrm=0x00)  # mod=0, reg=0, rm=0 -> [rax]
                    at = getattr(module, "LOW", 0x2000)
                    m.set_reg(module.cpu.RAX, at)
                    for j, byte in enumerate(struct.pack("<d", 1.5)):
                        m.mem[at + j] = byte
                    m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                    self.assertTrue(self.run_sse(module, m, two))
                    self.assertEqual(struct.unpack("<dd", m.xmm[0]), (want, 9.0))

    def test_rex_r_destination(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[8] = struct.pack("<dd", 1.5, 9.0)
                m.xmm[1] = struct.pack("<dd", 2.0, 7.0)
                self.assertTrue(self.run_sse(module, m, 0x5F, rex=0x44))
                self.assertEqual(struct.unpack("<dd", m.xmm[8]), (2.0, 9.0))
                self.assertIsNone(m.xmm[0])

    def test_nan_source_wins_and_nan_destination_replaced(self):
        for module in MODULES:
            for two in (0x5D, 0x5F):
                with self.subTest(module=module.__name__, two=two):
                    m = machine(module)
                    m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                    m.xmm[1] = struct.pack("<dd", float("nan"), 7.0)
                    self.assertTrue(self.run_sse(module, m, two))
                    low, high = struct.unpack("<dd", m.xmm[0])
                    self.assertTrue(math.isnan(low))
                    self.assertEqual(high, 9.0)
                    m.xmm[1] = struct.pack("<dd", 3.0, 7.0)
                    self.assertTrue(self.run_sse(module, m, two))
                    self.assertEqual(struct.unpack("<dd", m.xmm[0]), (3.0, 9.0))

    def test_equal_signed_zeros_keep_destination(self):
        for module in MODULES:
            for two in (0x5D, 0x5F):
                with self.subTest(module=module.__name__, two=two):
                    m = machine(module)
                    m.xmm[0] = struct.pack("<dd", -0.0, 9.0)
                    m.xmm[1] = struct.pack("<dd", 0.0, 7.0)
                    self.assertTrue(self.run_sse(module, m, two))
                    low, _ = struct.unpack("<dd", m.xmm[0])
                    self.assertEqual(math.copysign(1.0, low), -1.0)

    def test_other_prefixes_refused(self):
        # Bare 0F 5D/5F are minps/maxps, F3 forms are minss/maxss and
        # 66 forms are minpd/maxpd: refuse (False) instead of
        # executing the wrong instruction.
        for module in MODULES:
            for two in (0x5D, 0x5F):
                for kw in ({"rep": 0}, {"rep": 0xF3}, {"rep": 0, "wide16": True},
                           {"rep": 0xF2, "wide16": True}):
                    with self.subTest(module=module.__name__, two=two, kw=kw):
                        m = machine(module)
                        m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                        m.xmm[1] = struct.pack("<dd", 4.0, 7.0)
                        self.assertFalse(self.run_sse(module, m, two, **kw))
                        self.assertEqual(struct.unpack("<dd", m.xmm[0]), (2.5, 9.0))


if __name__ == "__main__":
    unittest.main()
