import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_amount_scaler_115 as scaler  # noqa: E402
import decimal_from_f64_115 as from_f64  # noqa: E402

MODULES = (scaler, from_f64)
# Sign bits set in bytes 0, 3, 6, 8, 9, 11, 12, 13, 14 -> mask 0x6d49,
# confirmed against the native instruction (gcc + _mm_movemask_epi8).
SRC = bytes((i * 17 + (0x80 if i % 3 == 0 else 0)) & 0xFF for i in range(16))


def machine(module, modrm=0xC1):
    """Machine over an image whose first byte is the given ModRM."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(m, rep=0, wide16=True, rex=0, rexr=0, key=(0x0F, 0xD7)):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=4, off=0)
    m.two_byte(insn, key, 64 if rex & 8 else 16, rexr, 0x1000)


class PmovmskbTests(unittest.TestCase):
    """PMOVMSKB (66 0F D7) in both decimal evaluators.

    Both tools model the neighbouring packed store MOVUPS (0F 11) via
    the shared evaluator, but PMOVMSKB fell through and was refused
    as not modelled.  It writes the sign bit of each of the 16 source
    xmm bytes into the destination general register, bit i from
    byte i; the source is register-only and the 66h prefix mandatory.
    """

    def test_sign_bits_collected(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)  # pmovmskb eax, xmm1
                m.xmm[1] = SRC
                m.set_reg(0, 0xDEADBEEF)
                run(m)
                self.assertEqual(m.get(0, 64), 0x6D49)

    def test_all_and_no_sign_bits(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[1] = bytes([0x80] * 16)
                run(m)
                self.assertEqual(m.get(0, 64), 0xFFFF)
                m.xmm[1] = bytes([0x7F] * 16)
                run(m)
                self.assertEqual(m.get(0, 64), 0)

    def test_rex_r_and_rex_b_select_high_registers(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # pmovmskb r9d, xmm10: modrm reg=1 rm=2, REX.R + REX.B
                m = machine(module, modrm=0xCA)
                m.xmm[10] = SRC
                run(m, rex=0x45, rexr=8)
                self.assertEqual(m.get(9, 64), 0x6D49)

    def test_rex_w_destination(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[1] = SRC
                m.set_reg(0, 0xFFFFFFFFFFFFFFFF)
                run(m, rex=0x48)
                self.assertEqual(m.get(0, 64), 0x6D49)

    def test_unknown_source_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[1] = None
                run(m)
                self.assertIsNone(m.get(0, 64))

    def test_memory_form_rejected(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x08)  # mod=0: #UD for pmovmskb
                m.set_reg(0, 0x2000)
                m.xmm[1] = SRC
                with self.assertRaises(module.cpu.ToolError):
                    run(m)

    def test_missing_66_or_rep_prefix_rejected(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[1] = SRC
                with self.assertRaises(module.cpu.ToolError):
                    run(m, wide16=False)  # MMX form, not modelled
                with self.assertRaises(module.cpu.ToolError):
                    run(m, rep=0xF3)

    def test_movups_sibling_still_works(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x08)  # movups [rax], xmm1
                m.set_reg(0, 0x2000)
                m.xmm[1] = bytes(range(16))
                run(m, wide16=False, key=(0x0F, 0x11))
                self.assertEqual(bytes(m.mem[0x2000 + i] for i in range(16)),
                                 bytes(range(16)))


if __name__ == "__main__":
    unittest.main()
