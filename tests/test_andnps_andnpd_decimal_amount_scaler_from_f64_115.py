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
WANT = bytes((~a & 0xFF) & b for a, b in zip(DST, SRC))


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(module, m, two=0x55, wide16=False, rep=0, rex=0, rexr=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=3, off=0)
    m.two_byte(insn, (0x0F, two), 32, rexr, 0x1000)


class AndnpsAndnpdTests(unittest.TestCase):
    """ANDNPS (0F 55) and ANDNPD (66 0F 55) in both decimal evaluators.

    Both tools model the neighbouring packed logical forms ANDPS/ANDPD
    (0F 54) and ORPS/ORPD (0F 56) in their two_byte() overrides, but the
    middle form ANDNPS/ANDNPD fell through to the shared evaluator, which
    refuses it as not modelled.  The 66h prefix only selects the lane
    width; dest = ~dest & src bitwise over all 128 bits either way.
    """

    def test_andnps_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                m.flags = [True, False, True, False, True]
                run(module, m)
                self.assertEqual(m.xmm[0], WANT)
                self.assertEqual(m.xmm[1], SRC)  # source unchanged
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_andnpd_register_wide16(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                run(module, m, wide16=True)
                self.assertEqual(m.xmm[0], WANT)

    def test_andnps_memory_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)  # mod=0, reg=0, rm=0 -> [rax]
                m.set_reg(module.cpu.RAX, 0x2000)
                lo, hi = struct.unpack("<QQ", SRC)
                m.store(0x2000, 8, lo)
                m.store(0x2008, 8, hi)
                m.xmm[0] = DST
                run(module, m, wide16=True)
                self.assertEqual(m.xmm[0], WANT)

    def test_rex_r_destination_and_rex_b_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[8], m.xmm[9] = DST, SRC
                run(module, m, rex=0x45, rexr=8)
                self.assertEqual(m.xmm[8], WANT)
                self.assertIsNone(m.xmm[0])

    def test_self_andn_clears_destination(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xC0)  # reg=0, rm=0
                m.xmm[0] = SRC
                run(module, m)
                self.assertEqual(m.xmm[0], bytes(16))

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

    def test_rep_prefix_refused(self):
        # F2/F3 0F 55 are #UD, not scalar forms.
        for module in MODULES:
            for rep in (0xF2, 0xF3):
                with self.subTest(module=module.__name__, rep=rep):
                    m = machine(module)
                    m.xmm[0], m.xmm[1] = DST, SRC
                    with self.assertRaises(module.cpu.ToolError):
                        run(module, m, rep=rep)
                    self.assertEqual(m.xmm[0], DST)

    def test_neighbouring_andps_orps_unchanged(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                run(module, m, two=0x54)
                self.assertEqual(m.xmm[0], bytes(a & b for a, b in zip(DST, SRC)))
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                run(module, m, two=0x56, wide16=True)
                self.assertEqual(m.xmm[0], bytes(a | b for a, b in zip(DST, SRC)))


if __name__ == "__main__":
    unittest.main()
