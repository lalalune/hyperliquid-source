import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_amount_scaler_115 as scaler  # noqa: E402
import decimal_from_f64_115 as from_f64  # noqa: E402

MODULES = (scaler, from_f64)


def machine(module):
    """Machine over a zeroed image; BSWAP carries no ModRM byte."""
    m = module.Machine.__new__(module.Machine)
    module.cpu.Machine.__init__(
        m, types.SimpleNamespace(data=bytes(64)))
    return m


def run(m, two=0xC9, bits=32, rex=0, wide16=False, rep=0):
    insn = types.SimpleNamespace(modrm=None, rex=rex, rep=rep,
                                 wide16=wide16, va=0x1000, size=2, off=0)
    m.two_byte(insn, (0x0F, two), bits, 0, 0x1000)


class BswapTests(unittest.TestCase):
    """BSWAP (0F C8+rd) in both decimal evaluators.

    Both tools model the neighbouring two-byte forms ANDPS/ORPS
    (0F 54/56) in their two_byte() overrides, but BSWAP fell through
    to the shared evaluator, which refuses it as not modelled.
    BSWAP reverses the operand bytes: the 32-bit form zeroes the
    upper half, REX.W reverses all eight bytes, REX.B extends the
    register field, and flags are untouched.
    """

    def test_bswap_r32_zero_extends(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.set_reg(1, 0x0123456789ABCDEF)
                m.flags = [True, False, True, False, True]
                run(m)  # bswap ecx
                self.assertEqual(m.regs[1], 0xEFCDAB89)
                self.assertEqual(m.known[1], module.cpu.U64)
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_bswap_r64_reverses_all_bytes(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.set_reg(1, 0x0123456789ABCDEF)
                run(m, bits=64, rex=0x48)  # bswap rcx
                self.assertEqual(m.regs[1], 0xEFCDAB8967452301)

    def test_bswap_rex_b_extends_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.set_reg(8, 0x1122334455667788)
                m.set_reg(0, 0xAABBCCDD)
                run(m, two=0xC8, rex=0x41)  # bswap r8d, rax untouched
                self.assertEqual(m.regs[8], 0x88776655)
                self.assertEqual(m.regs[0], 0xAABBCCDD)
                m.set_reg(8, 0x0123456789ABCDEF)
                run(m, two=0xC8, bits=64, rex=0x49)  # bswap r8
                self.assertEqual(m.regs[8], 0xEFCDAB8967452301)

    def test_bswap_byte_patterns(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for value, want in ((0, 0), (0xFFFFFFFF, 0xFFFFFFFF),
                                    (0x80000000, 0x00000080),
                                    (0x000000FF, 0xFF000000)):
                    m = machine(module)
                    m.set_reg(2, value)
                    run(m, two=0xCA)  # bswap edx
                    self.assertEqual(m.regs[2], want)

    def test_bswap_twice_restores(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.set_reg(3, 0x0123456789ABCDEF)
                run(m, two=0xCB, bits=64, rex=0x48)
                run(m, two=0xCB, bits=64, rex=0x48)
                self.assertEqual(m.regs[3], 0x0123456789ABCDEF)

    def test_bswap_unknown_operand_stays_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)  # registers start unknown
                run(m)
                self.assertEqual(m.known[1], 0)
                self.assertIsNone(m.get(1, 32))

    def test_bswap_prefixed_forms_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 66h selects the 16-bit form, whose result is
                # undefined; F2/F3 is not a BSWAP prefix.
                for kwargs in ({"bits": 16, "wide16": True},
                               {"rep": 0xF2}, {"rep": 0xF3}):
                    m = machine(module)
                    m.set_reg(1, 0x0123456789ABCDEF)
                    with self.assertRaises(module.cpu.ToolError):
                        run(m, **kwargs)
                    self.assertEqual(m.regs[1], 0x0123456789ABCDEF)

    def test_andps_sibling_still_works(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.image.data = bytes([0xC1]) + bytes(63)
                m.xmm[0] = bytes(range(16))
                m.xmm[1] = bytes([0xF0] * 16)
                insn = types.SimpleNamespace(modrm=0, rex=0, rep=0,
                                             wide16=False, va=0x1000,
                                             size=3, off=0)
                m.two_byte(insn, (0x0F, 0x54), 32, 0, 0x1000)
                self.assertEqual(m.xmm[0],
                                 bytes(b & 0xF0 for b in range(16)))


if __name__ == "__main__":
    unittest.main()
