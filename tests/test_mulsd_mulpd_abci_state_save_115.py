import math
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import abci_state_save_generic_115 as generic  # noqa: E402
import abci_state_save_timed_115 as timed  # noqa: E402

MODULES = (generic, timed)


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    image = types.SimpleNamespace(data=bytes(data))
    module.cpu.Machine.__init__(m, image)
    return m


def insn(rep=0, wide16=False, rex=0):
    return types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=5)


class MulsdMulpdTests(unittest.TestCase):
    """F2 0F 59 mulsd / 66 0F 59 mulpd in both abci state-save evaluators.

    Neither decoder modelled 0F 59: the timed tool's sse() handled the
    neighbouring addsd/subsd/divsd (0F 58/5C/5E) but not the multiply, and
    the generic tool had no SSE override at all, so both fell through to
    the shared evaluator's "not modelled" failure.
    """

    def run_sse(self, module, m, **kw):
        return m.sse(insn(**kw), 0x59, m.image.data)

    def test_mulsd_register_low_lane_high_preserved(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                m.xmm[1] = struct.pack("<dd", 4.0, 7.0)
                self.assertTrue(self.run_sse(module, m, rep=0xF2))
                self.assertEqual(struct.unpack("<dd", m.xmm[0]), (10.0, 9.0))
                self.assertEqual(m.pc, 0x1005)

    def test_mulpd_register_both_lanes(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<dd", 2.5, -3.0)
                m.xmm[1] = struct.pack("<dd", 4.0, 7.0)
                self.assertTrue(self.run_sse(module, m, wide16=True))
                self.assertEqual(struct.unpack("<dd", m.xmm[0]), (10.0, -21.0))

    def test_mulsd_memory_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)  # mod=0, reg=0, rm=0 -> [rax]
                m.set_reg(module.cpu.RAX, 0x2000)
                m.store(0x2000, 8, struct.unpack("<Q", struct.pack("<d", 3.0))[0])
                m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                self.assertTrue(self.run_sse(module, m, rep=0xF2))
                self.assertEqual(struct.unpack("<dd", m.xmm[0]), (7.5, 9.0))

    def test_mulpd_memory_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)
                m.set_reg(module.cpu.RAX, 0x2000)
                lo, hi = struct.unpack("<QQ", struct.pack("<dd", 3.0, 0.5))
                m.store(0x2000, 8, lo)
                m.store(0x2008, 8, hi)
                m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                self.assertTrue(self.run_sse(module, m, wide16=True))
                self.assertEqual(struct.unpack("<dd", m.xmm[0]), (7.5, 4.5))

    def test_rex_r_destination(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[8] = struct.pack("<dd", 1.5, 9.0)
                m.xmm[1] = struct.pack("<dd", 2.0, 7.0)
                self.assertTrue(self.run_sse(module, m, rep=0xF2, rex=0x44))
                self.assertEqual(struct.unpack("<dd", m.xmm[8]), (3.0, 9.0))
                self.assertIsNone(m.xmm[0])

    def test_signed_zero_and_nan(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<dd", -2.0, float("inf"))
                m.xmm[1] = struct.pack("<dd", 0.0, 0.0)
                self.assertTrue(self.run_sse(module, m, wide16=True))
                low, high = struct.unpack("<dd", m.xmm[0])
                self.assertEqual(low, 0.0)
                self.assertEqual(math.copysign(1.0, low), -1.0)  # -0.0
                self.assertTrue(math.isnan(high))  # inf * 0

    def test_other_prefixes_refused(self):
        # Bare 0F 59 is mulps, F3 0F 59 is mulss, F2+66 is not modelled:
        # refuse (False) instead of executing the wrong instruction.
        for module in MODULES:
            for kw in ({}, {"rep": 0xF3}, {"rep": 0xF2, "wide16": True}):
                with self.subTest(module=module.__name__, kw=kw):
                    m = machine(module)
                    m.xmm[0] = struct.pack("<dd", 2.5, 9.0)
                    m.xmm[1] = struct.pack("<dd", 4.0, 7.0)
                    self.assertFalse(self.run_sse(module, m, **kw))
                    self.assertEqual(struct.unpack("<dd", m.xmm[0]), (2.5, 9.0))


if __name__ == "__main__":
    unittest.main()
