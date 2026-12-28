#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/AF/PF in order-band-gates / transport-hpack-decode (#115).

IMUL occurs in the named bodies of both tools
(order_band_gates_115 perp gate 0x4488300:
48 69 c2 10 27 00 00 imul rax,rdx,0x2710 at 0x4488596,
49 0f af cd imul rcx,r13 at 0x44886ad;
transport_hpack_decode_115 Huffman decode 0x179d5b0:
48 6b f0 68 imul rsi,rax,0x68 at 0x179e960,
48 0f af c1 imul rax,rcx at 0x179eb98).
MUL/IMUL (all forms) define only CF and OF, both set iff the product
does not fit the destination width; SF, ZF, AF and PF are undefined
(Intel SDM). Both interpreters left SF/ZF/AF (and order_band_gates
also PF) holding whatever the previous instruction produced, so a
later je/js/jl/setcc/cmov silently consumed a stale flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import order_band_gates_115 as gates  # noqa: E402
import transport_hpack_decode_115 as hpack  # noqa: E402

MODULES = (gates, hpack)
IMUL_RSI_RCX_70 = bytes.fromhex("486bf170")


def run_imul(mod, source):
    machine = mod.Machine(None)
    machine.regs[mod.RCX] = source
    machine.sf = machine.zf = machine.af = machine.pf = True
    machine.cf = machine.of = True
    row = mod.decode(lambda va, n: IMUL_RSI_RCX_70.ljust(16, b"\x90")[:n],
                     0x1000)
    machine.step(row)
    return machine


def run(mod, code, setup):
    machine = mod.Machine(None)
    setup(machine)
    machine.sf = machine.zf = machine.af = machine.pf = True
    machine.cf = machine.of = True
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class ImulUndefFlags(unittest.TestCase):
    def test_undefined_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_imul(mod, 3)
            self.assertEqual(m.regs[mod.RSI], 0x150, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_condition_on_undefined_flag_halts_both(self):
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
            m = run_imul(mod, 1 << 62)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)
            self.assertTrue(m.condition(2), mod.__name__)   # jb
            self.assertTrue(m.condition(0), mod.__name__)   # jo
            m = run_imul(mod, 3)
            self.assertFalse(m.condition(2), mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)


    def test_div_all_flags_poisoned_both(self):
        for mod in MODULES:
            for code in ("48f7f3",):  # div rbx (idiv shares the poison branch)
                def setup(m):
                    m.regs[mod.RAX] = 100
                    m.regs[mod.RDX] = 0
                    m.regs[mod.RBX] = 7
                m = run(mod, bytes.fromhex(code), setup)
                self.assertEqual(m.regs[mod.RAX], 14, (mod.__name__, code))
                self.assertEqual(m.regs[mod.RDX], 2, (mod.__name__, code))
                for flag in ("cf", "of", "sf", "zf", "af", "pf"):
                    self.assertIsNone(getattr(m, flag),
                                      (mod.__name__, code, flag))
                for cc in (0, 2, 4, 6, 8, 10, 12, 14):
                    with self.assertRaises(mod.Halt,
                                           msg="%s %s cc=%d" % (mod.__name__, code, cc)):
                        m.condition(cc)


if __name__ == "__main__":
    unittest.main()
