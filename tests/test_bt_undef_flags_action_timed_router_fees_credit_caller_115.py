#!/usr/bin/env python3
"""BT/BTS/BTR/BTC undefined flags in action-timed-router / fees-credit-caller (#115).

Bit tests occur in the named bodies of both tools
(action_timed_router_115 body 0x55f99b0: 0f a3 c1 bt ecx,eax at
0x55f99de and 0x55faaae;
fees_credit_caller_115 body 0x3c10000: 49 0f a3 ff bt r15,rdi at
0x3c131cb, 4d 0f a3 d7 bt r15,r10 at 0x3c133f3).
For BT/BTS/BTR/BTC only CF is defined (the selected bit); OF, SF, AF
and PF are undefined and ZF is unaffected (Intel SDM). Both
interpreters set CF and left OF/SF/PF stale, so a later
jo/js/jp/jl/setcc/cmov silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_timed_router_115 as router  # noqa: E402
import fees_credit_caller_115 as fees  # noqa: E402

MODULES = (router, fees)


def run(mod, hexbytes, rax=0x20, rcx=5):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RCX] = rcx
    machine.of = machine.sf = machine.pf = True  # stale values
    machine.zf = True
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class BtUndefFlags(unittest.TestCase):
    def test_bit_test_poisons_of_sf_pf_both(self):
        for mod in MODULES:
            # bt rax,rcx / btr rax,rcx / btc rax,rcx / bt rax,5
            for code in ("480fa3c8", "480fb3c8", "480fbbc8",
                         "480fbae005"):
                m = run(mod, code)
                self.assertIs(m.cf, True, (mod.__name__, code))
                self.assertIsNone(m.of, (mod.__name__, code))
                self.assertIsNone(m.sf, (mod.__name__, code))
                self.assertIsNone(m.pf, (mod.__name__, code))
                self.assertIs(m.zf, True, (mod.__name__, code))
            m = run(mod, "480fa3c8", rax=0)  # selected bit clear
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)

    def test_bts_poisons_too(self):
        m = run(router, "480fabc8")  # bts rax,rcx (router decodes it)
        self.assertIs(m.cf, True)
        self.assertIsNone(m.of)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.pf)

    def test_condition_on_undefined_flags_halts_both(self):
        for mod in MODULES:
            m = run(mod, "480fa3c8")  # bt rax,rcx
            # jo/jno/js/jns/jp/jnp/jl/jge/jle/jg read OF, SF or PF
            for code in (0, 1, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertTrue(m.condition(2), mod.__name__)   # jb: CF only
            self.assertFalse(m.condition(3), mod.__name__)  # jae: CF only
            self.assertTrue(m.condition(4), mod.__name__)   # je: ZF only

    def test_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run(mod, "480fa3c8")
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # cmp rax,rax restores OF/SF/PF
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)  # jo


if __name__ == "__main__":
    unittest.main()
