import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_amount_scaler_115 as scaler  # noqa: E402
import decimal_from_f64_115 as from_f64  # noqa: E402

MODULES = (scaler, from_f64)
# 0, -1, 2**24 + 1 (rounds to 2**24), -(2**31) (exact)
SRC = struct.pack("<4i", 0, -1, (1 << 24) + 1, -(1 << 31))
WANT = struct.pack("<4f", 0.0, -1.0, float(1 << 24), float(-(1 << 31)))


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(module, m, wide16=False, rep=0, rex=0, rexr=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=3, off=0)
    m.two_byte(insn, (0x0F, 0x5B), 32, rexr, 0x1000)


class Cvtdq2psTests(unittest.TestCase):
    """CVTDQ2PS (0F 5B) in both decimal evaluators.

    Neither tool modelled it: the amount scaler's two_byte() override adds
    PAND/PSHUFD/MOVD and ANDPS/ORPS, the float-to-decimal tool's override
    adds MOVQ/MOVDQU and ANDPS/ORPS, and the shared evaluator falls
    through to "not modelled" for 0F 5B, so `0f 5b c1` was refused by
    both.  The 66h/F3 forms are other conversions (CVTPS2DQ/CVTDQ2PD)
    and F2 is #UD, so prefixed forms must stay refused.
    """

    def test_register_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = bytes(range(0x10))
                m.xmm[1] = SRC
                m.flags = [True, False, True, False, True]
                run(module, m)
                self.assertEqual(m.xmm[0], WANT)
                self.assertEqual(m.xmm[1], SRC)  # source unchanged
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_rounding_and_extremes(self):
        # 2**31 - 1 rounds up to 2**31; -(2**24) - 1 rounds to -(2**24).
        src = struct.pack("<4i", (1 << 31) - 1, -(1 << 24) - 1, 3, -3)
        want = struct.pack("<4f", float(1 << 31), float(-(1 << 24)), 3.0, -3.0)
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[1] = src
                run(module, m)
                self.assertEqual(m.xmm[0], want)

    def test_memory_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)  # mod=0, reg=0, rm=0 -> [rax]
                m.set_reg(module.cpu.RAX, 0x2000)
                lo, hi = struct.unpack("<QQ", SRC)
                m.store(0x2000, 8, lo)
                m.store(0x2008, 8, hi)
                run(module, m)
                self.assertEqual(m.xmm[0], WANT)

    def test_rex_r_destination_and_rex_b_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[9] = SRC
                run(module, m, rex=0x45, rexr=8)
                self.assertEqual(m.xmm[8], WANT)
                self.assertIsNone(m.xmm[0])

    def test_unknown_source_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = WANT  # xmm1 left unknown
                run(module, m)
                self.assertIsNone(m.xmm[0])

    def test_unaligned_memory_source_faults(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)
                m.set_reg(module.cpu.RAX, 0x2008)  # 8-aligned, not 16
                m.xmm[0] = WANT
                with self.assertRaises(module.cpu.ToolError):
                    run(module, m)
                self.assertEqual(m.xmm[0], WANT)

    def test_prefixed_forms_refused(self):
        for module in MODULES:
            for wide16, rep in ((True, 0), (False, 0xF3), (False, 0xF2)):
                with self.subTest(module=module.__name__, wide16=wide16, rep=rep):
                    m = machine(module)
                    m.xmm[0], m.xmm[1] = WANT, SRC
                    with self.assertRaises(module.cpu.ToolError):
                        run(module, m, wide16=wide16, rep=rep)
                    self.assertEqual(m.xmm[0], WANT)


if __name__ == "__main__":
    unittest.main()
