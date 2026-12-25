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
DST = bytes(range(0x00, 0x10))
SRC = bytes(range(0xF0, 0x100))


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(module, m, two, wide16=False, rep=0, rex=0, rexr=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=3, off=0)
    m.two_byte(insn, (0x0F, two), 32, rexr, 0x1000)


class AndpsOrpsTests(unittest.TestCase):
    """ANDPS/ORPS (0F 54/56) and ANDPD/ORPD (66 0F 54/56) in both decimal
    evaluators.

    Neither tool modelled the packed logical forms: the amount scaler's
    two_byte() override added the integer PAND (66 0F DB) but not ANDPS,
    the float-to-decimal tool's override added MOVQ/MOVDQU only, and the
    shared evaluator handles XORPS (0F 57, self-xor only) but falls
    through to "not modelled" for 0F 54/56.  The 66h prefix only selects
    the lane width; the operation is bitwise over all 128 bits either way.
    """

    def test_andps_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                run(module, m, 0x54)
                self.assertEqual(m.xmm[0], bytes(a & b for a, b in zip(DST, SRC)))
                self.assertEqual(m.xmm[1], SRC)  # source unchanged

    def test_orpd_register_wide16(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                run(module, m, 0x56, wide16=True)
                self.assertEqual(m.xmm[0], bytes(a | b for a, b in zip(DST, SRC)))

    def test_andpd_and_orps_memory_source(self):
        for module in MODULES:
            for two, wide16, op in ((0x54, True, int.__and__), (0x56, False, int.__or__)):
                with self.subTest(module=module.__name__, two=two):
                    m = machine(module, modrm=0x00)  # mod=0, reg=0, rm=0 -> [rax]
                    m.set_reg(module.cpu.RAX, 0x2000)
                    lo, hi = struct.unpack("<QQ", SRC)
                    m.store(0x2000, 8, lo)
                    m.store(0x2008, 8, hi)
                    m.xmm[0] = DST
                    run(module, m, two, wide16=wide16)
                    self.assertEqual(m.xmm[0],
                                     bytes(op(a, b) for a, b in zip(DST, SRC)))

    def test_rex_r_destination_and_rex_b_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[8], m.xmm[9] = DST, SRC
                run(module, m, 0x54, rex=0x45, rexr=8)
                self.assertEqual(m.xmm[8], bytes(a & b for a, b in zip(DST, SRC)))
                self.assertIsNone(m.xmm[0])

    def test_unknown_operand_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = DST  # xmm1 left unknown
                run(module, m, 0x56)
                self.assertIsNone(m.xmm[0])
                m = machine(module)
                m.xmm[1] = SRC  # xmm0 left unknown
                run(module, m, 0x54)
                self.assertIsNone(m.xmm[0])

    def test_unaligned_memory_source_faults(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)
                m.set_reg(module.cpu.RAX, 0x2008)  # 8-aligned, not 16
                m.xmm[0] = DST
                with self.assertRaises(module.cpu.ToolError):
                    run(module, m, 0x54)
                self.assertEqual(m.xmm[0], DST)

    def test_rep_prefix_refused(self):
        # F2/F3 0F 54/56 are #UD, not scalar forms: refuse them instead of
        # executing the packed instruction.
        for module in MODULES:
            for rep in (0xF2, 0xF3):
                with self.subTest(module=module.__name__, rep=rep):
                    m = machine(module)
                    m.xmm[0], m.xmm[1] = DST, SRC
                    with self.assertRaises(module.cpu.ToolError):
                        run(module, m, 0x56, rep=rep)
                    self.assertEqual(m.xmm[0], DST)


if __name__ == "__main__":
    unittest.main()
