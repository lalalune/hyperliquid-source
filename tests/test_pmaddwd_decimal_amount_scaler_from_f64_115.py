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
# Word pairs cover mixed signs, the -32768/32767 boundary, exact
# cancellation and a zero word.
DST = struct.pack("<8h", 2, -3, 0x7FFF, -0x8000, 100, -100, 0, 1)
SRC = struct.pack("<8h", 3, 4, 2, 2, -5, -5, 12345, -0x8000)
WANT = struct.pack("<4i", -6, -2, 0, -0x8000)
SELF = struct.pack("<4i", 13, 0x7FFF * 0x7FFF + 0x8000 * 0x8000, 20000, 1)


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(module, m, two=0xF5, wide16=True, rep=0, rex=0, rexr=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=4, off=0)
    m.two_byte(insn, (0x0F, two), 32, rexr, 0x1000)


class PmaddwdTests(unittest.TestCase):
    """PMADDWD (66 0F F5) in both decimal evaluators.

    Both tools model the neighbouring packed SSE forms ANDPS/ORPS
    (0F 54/56) in their two_byte() overrides, but PMADDWD fell
    through to the shared evaluator, which refuses it as not
    modelled.  Each dword lane is the sum of the two signed 16-bit
    products in that lane, with flags untouched.
    """

    def test_pmaddwd_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                m.flags = [True, False, True, False, True]
                run(module, m)
                self.assertEqual(m.xmm[0], WANT)
                self.assertEqual(m.xmm[1], SRC)  # source unchanged
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_pmaddwd_memory_source(self):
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

    def test_self_pmaddwd_squares_and_adds(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xC0)  # reg=0, rm=0
                m.xmm[0] = DST
                run(module, m)
                self.assertEqual(m.xmm[0], SELF)

    def test_int16_min_self_product_lane_wraps(self):
        # (-32768)*(-32768) + (-32768)*(-32768) = 2**31, one past the
        # signed dword maximum; hardware wraps the lane to 0x80000000
        # instead of faulting.
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xC0)  # reg=0, rm=0
                m.xmm[0] = struct.pack("<8h", *([-0x8000] * 8))
                run(module, m)
                self.assertEqual(m.xmm[0], struct.pack("<4I", *([0x80000000] * 4)))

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
        # Plain 0F F5 is the 64-bit MMX form; F2/F3 66 0F F5 is #UD.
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
