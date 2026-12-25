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
DST = bytes([0x00, 0x01, 0x7F, 0x80, 0xFF, 0x10, 0x05, 0xFF,
             0x03, 0x00, 0xC8, 0x64, 0x01, 0xFE, 0x80, 0x2A])
SRC = bytes([0x01, 0x01, 0x80, 0x7F, 0x01, 0x20, 0x05, 0xFF,
             0x04, 0x00, 0xC7, 0x65, 0x00, 0xFF, 0x81, 0x29])


def _signed(v):
    return v - 256 if v >= 128 else v


WANT = bytes(min(127, max(-128, _signed(a) - _signed(b))) & 0xFF
             for a, b in zip(DST, SRC))


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(module, m, wide16=True, rep=0, rex=0, rexr=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=4, off=0)
    m.two_byte(insn, (0x0F, 0xE8), 32, rexr, 0x1000)


class PsubsbTests(unittest.TestCase):
    """PSUBSB (66 0F E8) in both decimal evaluators.

    Neither tool modelled the saturating signed byte subtract: the
    amount scaler's two_byte() override added pand/pshufd/movd and
    andps/orps, the float-to-decimal tool's override added
    andps/orps and movq/movdqu, and the shared decimal evaluator
    falls through to "not modelled" for 0F E8, so every PSUBSB in a
    node #115 body either tool runs (scaler 0x421e9d0 and helpers
    0x5c457a0/0x5c442f0/0x5c448a0/0x5c46bb0/0x5c456c0; converter
    0x5c43c60 and its f64 caller 0x43099f0) was refused.
    """

    def test_register_saturating_lanes_and_flags(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                m.flags = [True, False, True, False, True]
                run(module, m)
                self.assertEqual(m.xmm[0], WANT)
                self.assertEqual(m.xmm[1], SRC)  # source unchanged
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_memory_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)  # mod=0, reg=0, rm=0 -> [rax]
                m.set_reg(module.cpu.RAX, 0x2000)
                lo, hi = struct.unpack("<QQ", SRC)
                m.store(0x2000, 8, lo)
                m.store(0x2008, 8, hi)
                m.xmm[0] = DST
                run(module, m)
                self.assertEqual(m.xmm[0], WANT)

    def test_rex_r_destination_and_rex_b_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[8], m.xmm[9] = DST, SRC
                run(module, m, rex=0x45, rexr=8)
                self.assertEqual(m.xmm[8], WANT)
                self.assertIsNone(m.xmm[0])

    def test_unknown_operand_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = DST  # xmm1 left unknown
                run(module, m)
                self.assertIsNone(m.xmm[0])
                m = machine(module)
                m.xmm[1] = SRC  # xmm0 left unknown
                run(module, m)
                self.assertIsNone(m.xmm[0])

    def test_unaligned_memory_source_faults(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)
                m.set_reg(module.cpu.RAX, 0x2008)  # 8-aligned, not 16
                m.xmm[0] = DST
                with self.assertRaises(module.cpu.ToolError):
                    run(module, m)
                self.assertEqual(m.xmm[0], DST)

    def test_mmx_and_rep_prefix_refused(self):
        # 66h is mandatory: the unprefixed MMX form and F2/F3-prefixed
        # forms are refused instead of executing the packed instruction.
        for module in MODULES:
            for wide16, rep in ((False, 0), (True, 0xF2), (True, 0xF3)):
                with self.subTest(module=module.__name__, wide16=wide16, rep=rep):
                    m = machine(module)
                    m.xmm[0], m.xmm[1] = DST, SRC
                    with self.assertRaises(module.cpu.ToolError):
                        run(module, m, wide16=wide16, rep=rep)
                    self.assertEqual(m.xmm[0], DST)


if __name__ == "__main__":
    unittest.main()
