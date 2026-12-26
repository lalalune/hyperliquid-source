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
# High dwords are poison: pmuludq must ignore them entirely.
DST = struct.pack("<QQ", 0xDEADBEEF_00000003, 0x12345678_FFFFFFFF)
SRC = struct.pack("<QQ", 0x0BADF00D_00000007, 0x89ABCDEF_00000002)
WANT = struct.pack("<QQ", 3 * 7, 0xFFFFFFFF * 2)


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(module, m, two=0xF4, wide16=True, rep=0, rex=0, rexr=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=4, off=0)
    m.two_byte(insn, (0x0F, two), 32, rexr, 0x1000)


class PmuludqTests(unittest.TestCase):
    """PMULUDQ (66 0F F4) in both decimal evaluators.

    Both tools model the neighbouring packed SSE forms ANDPS/ORPS
    (0F 54/56) in their two_byte() overrides, but PMULUDQ fell through
    to the shared evaluator, which refuses it as not modelled.  Each
    qword lane multiplies the unsigned low dwords of destination and
    source into a full 64-bit product; high dwords are ignored and
    flags are untouched.
    """

    def test_pmuludq_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                m.flags = [True, False, True, False, True]
                run(module, m)
                self.assertEqual(m.xmm[0], WANT)
                self.assertEqual(m.xmm[1], SRC)  # source unchanged
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_pmuludq_memory_source(self):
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

    def test_self_pmuludq_squares_low_dwords(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xC0)  # reg=0, rm=0
                m.xmm[0] = DST
                run(module, m)
                self.assertEqual(
                    m.xmm[0],
                    struct.pack("<QQ", 3 * 3, 0xFFFFFFFF * 0xFFFFFFFF),
                )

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

    def test_bare_mmx_and_rep_prefix_refused(self):
        # Plain 0F F4 is the 64-bit MMX form; F2/F3 66 0F F4 is #UD.
        for module in MODULES:
            for wide16, rep in ((False, 0), (True, 0xF2), (True, 0xF3)):
                with self.subTest(module=module.__name__, wide16=wide16, rep=rep):
                    m = machine(module)
                    m.xmm[0], m.xmm[1] = DST, SRC
                    with self.assertRaises(module.cpu.ToolError):
                        run(module, m, wide16=wide16, rep=rep)
                    self.assertEqual(m.xmm[0], DST)

    def test_andps_sibling_still_works(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                run(module, m, two=0x54, wide16=False)
                self.assertEqual(
                    m.xmm[0], bytes(a & b for a, b in zip(DST, SRC)))


if __name__ == "__main__":
    unittest.main()
