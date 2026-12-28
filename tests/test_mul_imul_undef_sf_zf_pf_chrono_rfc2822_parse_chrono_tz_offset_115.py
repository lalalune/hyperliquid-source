#!/usr/bin/env python3
"""IMUL undefined SF/ZF/PF in chrono RFC2822 / tz-offset tools (#115).

Multiplies occur in the bodies both tools model (chrono_rfc2822_parse
digit scanner 0x161f900: 4d 6b c9 0a imul3 at 0x161f944, zone scanner
0x1625790: 69 c9 10 0e 00 00 / 45 6b c0 3c imul3 at 0x1625c2e/0x1625c34;
chrono_tz_offset timezone_offset 0x1625210: 6b d2 3c / 69 f6 10 0e 00 00
imul3 at 0x1625476/0x16254d0, plus the same zone scanner). For IMUL only
CF/OF are defined; SF/ZF/PF are undefined (Intel SDM). Both Machine
subclasses override imul2/imul3, set CF/OF, and left SF/ZF/PF stale
(bypassing even the shared evaluator's PF poison), so a later
je/js/jle/setcc silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import chrono_rfc2822_parse_115 as rfc  # noqa: E402
import chrono_tz_offset_115 as tz  # noqa: E402

MODULES = (rfc, tz)


def machine(mod):
    m = mod.Machine(None)
    m.sf = m.zf = m.pf = True  # stale values a multiply must not preserve
    return m


def imul3(mod, dest=1, src=1, imm=10, width=8):
    return mod.cpu.Insn(0x1000, 4, "imul3", ("r", dest), ("r", src),
                        width=width, target=imm)


class ImulUndefSfZfPf(unittest.TestCase):
    def test_imul3_poisons_sf_zf_pf(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[1] = 7
            self.assertEqual(m.step(imul3(mod)), 0x1004)
            self.assertEqual(m.regs[1], 70)
            self.assertIs(m.cf, False)
            self.assertIs(m.of, False)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_imul2_overflow_cf_of_kept_flags_poisoned(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[1] = 1 << 62
            m.regs[2] = 4
            row = mod.cpu.Insn(0x1000, 4, "imul2", ("r", 1), ("r", 2), width=8)
            m.step(row)
            self.assertIs(m.cf, True)
            self.assertIs(m.of, True)
            self.assertIsNone(m.sf)
            self.assertIsNone(m.zf)
            self.assertIsNone(m.pf)

    def test_condition_on_undefined_flags_raises(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[1] = 7
            m.step(imul3(mod))
            for code in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(0))   # jo: OF only
            self.assertTrue(m.condition(1))    # jno
            self.assertFalse(m.condition(2))   # jb: CF only
            self.assertTrue(m.condition(3))    # jae

    def test_cmp_restores_defined_flags(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[1] = 7
            m.step(imul3(mod))
            cmp_row = mod.cpu.Insn(0x1004, 3, "cmp", ("r", 1), ("r", 1), width=8)
            m.step(cmp_row)
            self.assertIs(m.zf, True)
            self.assertIs(m.sf, False)
            self.assertIsNotNone(m.pf)
            self.assertTrue(m.condition(4))    # je readable again


if __name__ == "__main__":
    unittest.main()
