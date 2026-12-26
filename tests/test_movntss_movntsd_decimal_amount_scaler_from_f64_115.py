import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_amount_scaler_115 as scaler  # noqa: E402
import decimal_from_f64_115 as from_f64  # noqa: E402

MODULES = (scaler, from_f64)
SRC = bytes(range(16))
AT = 0x2000


def machine(module, modrm=0x08):
    """Machine over an image whose first byte is the given ModRM ([rax] dest)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    m.set_reg(0, AT)
    return m


def run(m, rep=0xF3, wide16=False, rexr=0, key=(0x0F, 0x2B)):
    insn = types.SimpleNamespace(modrm=0, rex=0, rep=rep, wide16=wide16,
                                 va=0x1000, size=4, off=0)
    m.two_byte(insn, key, 32, rexr, 0x1000)


def stored(m, at, size):
    return bytes(m.mem[at + i] for i in range(size))


class MovntssMovntsdTests(unittest.TestCase):
    """MOVNTSS/MOVNTSD (F3/F2 0F 2B) in both decimal evaluators.

    Both tools model the neighbouring packed store MOVUPS (0F 11) via
    the shared evaluator, but the scalar non-temporal stores fell
    through and were refused as not modelled.  MOVNTSS stores the low
    32 bits of the xmm register to m32 and MOVNTSD the low 64 bits to
    m64; the non-temporal hint does not change the stored value and
    there is no alignment requirement.
    """

    def test_movntss_stores_low_dword(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)  # movntss [rax], xmm1
                m.xmm[1] = SRC
                run(m, rep=0xF3)
                self.assertEqual(stored(m, AT, 4), SRC[:4])
                self.assertNotIn(AT + 4, m.mem)

    def test_movntsd_stores_low_qword(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)  # movntsd [rax], xmm1
                m.xmm[1] = SRC
                run(m, rep=0xF2)
                self.assertEqual(stored(m, AT, 8), SRC[:8])
                self.assertNotIn(AT + 8, m.mem)

    def test_misaligned_destination_accepted(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.set_reg(0, AT + 1)
                m.xmm[1] = SRC
                run(m, rep=0xF3)
                self.assertEqual(stored(m, AT + 1, 4), SRC[:4])
                run(m, rep=0xF2)
                self.assertEqual(stored(m, AT + 1, 8), SRC[:8])

    def test_rex_r_selects_high_xmm(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)  # movntss [rax], xmm9 via REX.R
                m.xmm[1] = bytes([0xEE] * 16)
                m.xmm[9] = SRC
                run(m, rep=0xF3, rexr=8)
                self.assertEqual(stored(m, AT, 4), SRC[:4])

    def test_unknown_source_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.store(AT, 8, 0x1122334455667788)
                m.xmm[1] = None
                run(m, rep=0xF2)
                self.assertTrue(all(AT + i not in m.mem for i in range(8)))

    def test_register_form_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xC8)  # mod=3: #UD form
                m.xmm[1] = SRC
                with self.assertRaises(module.cpu.ToolError):
                    run(m, rep=0xF3)
                with self.assertRaises(module.cpu.ToolError):
                    run(m, rep=0xF2)

    def test_packed_forms_stay_unmodelled(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[1] = SRC
                with self.assertRaises(module.cpu.ToolError):
                    run(m, rep=0)  # movntps
                with self.assertRaises(module.cpu.ToolError):
                    run(m, rep=0, wide16=True)  # movntpd
                with self.assertRaises(module.cpu.ToolError):
                    run(m, rep=0xF3, wide16=True)

    def test_movups_store_regression(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)  # movups [rax], xmm1
                m.xmm[1] = SRC
                run(m, rep=0, key=(0x0F, 0x11))
                self.assertEqual(stored(m, AT, 16), SRC)


if __name__ == "__main__":
    unittest.main()
