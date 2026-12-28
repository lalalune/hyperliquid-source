#!/usr/bin/env python3
"""IMUL undefined SF/ZF/AF/PF in the oi-cap / oi-price-gate interpreters (#115).

IMUL occurs in the named bodies of both tools
(oi_cap_predicate_115 body 0x44883f0:
48 69 c2 10 27 00 00 imul rax,rdx,0x2710 at 0x4488596,
49 0f af cd imul rcx,r13 at 0x44886ad;
oi_price_gate_115 body 0x447c620:
4d 0f af f5 imul r14,r13 at 0x447c663).
IMUL (all forms) defines only CF and OF, both set iff the signed
product does not fit the destination width; SF, ZF, AF and PF are
undefined (Intel SDM). Both interpreters left SF/ZF/AF/PF holding
whatever the previous instruction produced, so a later
je/js/jl/setcc/cmov silently consumed a stale flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import oi_cap_predicate_115 as cap  # noqa: E402
import oi_price_gate_115 as gate  # noqa: E402

MODULES = (cap, gate)
IMUL_RSI_RCX_70 = bytes.fromhex("486bf170")


def run_imul(mod, source):
    machine = mod.Machine(None)
    machine.regs[mod.RCX] = source
    # Stale defined-looking values from a previous instruction.
    machine.sf = machine.zf = machine.af = machine.pf = True
    machine.cf = machine.of = True
    row = mod.decode(lambda va, n: IMUL_RSI_RCX_70.ljust(16, b"\x90")[:n],
                     0x1000)
    machine.step(row)
    return machine


class ImulUndefFlags(unittest.TestCase):
    def test_undefined_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_imul(mod, 3)  # 3 * 0x70 = 0x150, fits
            self.assertEqual(m.regs[mod.RSI], 0x150, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_condition_on_undefined_flag_halts_both(self):
        # je, jne, jbe, js, jp, jl, jle read SF/ZF/PF.
        for mod in MODULES:
            m = run_imul(mod, 3)
            for code in (4, 5, 6, 8, 10, 12, 14):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_setcc_on_undefined_flag_halts_both(self):
        for mod in MODULES:
            m = run_imul(mod, 3)
            row = mod.decode(
                lambda va, n: bytes.fromhex("0f94c0").ljust(16, b"\x90")[:n],
                0x1000)  # sete al
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(row)

    def test_defined_cf_of_conditions_still_work_both(self):
        for mod in MODULES:
            m = run_imul(mod, 1 << 62)  # product overflows signed 64
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)
            self.assertTrue(m.condition(2), mod.__name__)   # jb
            self.assertTrue(m.condition(0), mod.__name__)   # jo
            m = run_imul(mod, 3)
            self.assertFalse(m.condition(2), mod.__name__)  # jb
            self.assertFalse(m.condition(0), mod.__name__)  # jo


if __name__ == "__main__":
    unittest.main()
