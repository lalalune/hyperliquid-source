#!/usr/bin/env python3
"""DIV/IDIV undefined flags in funding-premium / mid-market-order-builder (#115).

Pinned bodies use these instructions (funding_premium115 book walk
0x46a6370: 48 f7 f7 div rdi at 0x46a673f, plus 48 f7 f1 div rcx at
0x46a679f; mid_market_order_builder_115 body 0x58f4de2:
48 f7 f1 div rcx at 0x58f4e33). DIV and IDIV leave CF, OF, SF, ZF,
AF and PF all undefined (Intel SDM). Both interpreters left every
flag holding whatever the previous instruction produced, so a later
je/jb/js/jl/setcc/cmov/adc silently consumed a stale flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115 as premium  # noqa: E402
import mid_market_order_builder_115 as builder  # noqa: E402

MODULES = (premium, builder)
DIV_RDI = bytes.fromhex("48f7f7")    # div rdi
IDIV_RCX = bytes.fromhex("48f7f9")   # idiv rcx
FLAGS = ("cf", "of", "sf", "zf", "af", "pf")


def run(mod, code, setup):
    machine = mod.Machine(None)
    setup(machine)
    for flag in FLAGS:
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


def run_div(mod):
    def setup(m):
        m.regs[mod.RAX] = 100
        m.regs[mod.RDX] = 0
        m.regs[mod.RDI] = 7
    return run(mod, DIV_RDI, setup)


def run_idiv(mod):
    def setup(m):
        m.regs[mod.RAX] = (-100) & ((1 << 64) - 1)
        m.regs[mod.RDX] = (1 << 64) - 1
        m.regs[mod.RCX] = 7
    return run(mod, IDIV_RCX, setup)


class DivIdivUndefFlags(unittest.TestCase):
    def test_div_undefined_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_div(mod)
            self.assertEqual(m.regs[mod.RAX], 14, mod.__name__)
            self.assertEqual(m.regs[mod.RDX], 2, mod.__name__)
            for flag in FLAGS:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_idiv_undefined_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_idiv(mod)
            self.assertEqual(m.regs[mod.RAX] & ((1 << 64) - 1),
                             (-14) & ((1 << 64) - 1), mod.__name__)
            self.assertEqual(m.regs[mod.RDX] & ((1 << 64) - 1),
                             (-2) & ((1 << 64) - 1), mod.__name__)
            for flag in FLAGS:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_condition_on_undefined_flag_halts_both(self):
        for mod in MODULES:
            m = run_div(mod)
            for code in range(16):  # every jcc/setcc condition
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_setcc_and_adc_on_undefined_flag_halt_both(self):
        for mod in MODULES:
            m = run_idiv(mod)
            for code in ("0f94c0", "4811c8"):  # sete al; adc rax, rcx
                row = mod.decode(
                    lambda va, n, c=code: bytes.fromhex(c).ljust(16, b"\x90")[:n],
                    0x1000)
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.step(row)


if __name__ == "__main__":
    unittest.main()
