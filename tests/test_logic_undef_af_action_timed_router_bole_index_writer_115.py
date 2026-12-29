#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in action-timed-router / bole-index-writer (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
action_timed_router_115 body 0x55f99b0..0x55faa79 has 84d2
(test dl, dl) at 0x55f99cd, 84c0 (test al, al) at 0x55f99ee and
31d2 (xor edx, edx) at 0x55fa752; bole_index_writer_115 body
0x36a0200..0x36a08ad has 31c9 (xor ecx, ecx) at 0x36a02a7,
4909ee (or r14, rbp) at 0x36a02cb, 4885db (test rbx, rbx) at
0x36a02e4 and 20c3 (and bl, al) at 0x36a02f0.
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from
the result and AF is architecturally undefined (Intel SDM). Both
interpreters never initialised AF in Machine and set_logic left any
previous AF in place, so stale/uninitialised state survived as if
defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_timed_router_115 as router  # noqa: E402
import bole_index_writer_115 as bole  # noqa: E402

MODULES = (router, bole)


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def machine(mod, value=0xF0F0F0F0F0F0F0F0):
    m = mod.Machine(None)
    m.regs[mod.RAX] = value
    m.regs[mod.RCX] = 0x0F0F0F0F0F0F0F0F
    m.regs[mod.RDX] = 0x1234
    m.regs[mod.RSI] = 0x5678
    m.regs[mod.RSP] = mod.STACK_TOP - 0x100
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.af = True
    return m


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_and_or_xor_test_poison_af(self):
        for mod in MODULES:
            for code in ("4821c8",    # and rax, rcx
                         "4809c8",    # or rax, rcx
                         "4831c8",    # xor rax, rcx
                         "4885c0",    # test rax, rax
                         "84d2",      # test dl, dl (pinned form, router)
                         "20c3"):     # and bl, al (pinned form, bole)
                m = machine(mod)
                m.regs[mod.RBX] = 0xFF
                step(mod, m, code)
                self.assertIsNone(m.af, (mod.__name__, code))
                self.assertIs(m.cf, False, (mod.__name__, code))
                self.assertIs(m.of, False, (mod.__name__, code))

    def test_add_cmp_define_af_after_logic(self):
        for mod in MODULES:
            m = machine(mod, value=1)
            step(mod, m, "4831c0")       # xor rax, rax -> af poisoned
            self.assertIsNone(m.af, mod.__name__)
            m.regs[mod.RAX] = 1
            step(mod, m, "4883c00f")     # add rax, 15: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m = machine(mod, value=0x10)
            step(mod, m, "4883f801")     # cmp rax, 1: nibble borrow
            self.assertIs(m.af, True, mod.__name__)
            m = machine(mod, value=0x11)
            step(mod, m, "4883f801")     # cmp rax, 1: no borrow
            self.assertIs(m.af, False, mod.__name__)

    def test_condition_halts_on_poisoned_flag(self):
        for mod in MODULES:
            m = machine(mod)
            m.of = None
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.condition(0)   # jo reads OF
            self.assertTrue(m.condition(2))  # je reads ZF, still defined


if __name__ == "__main__":
    unittest.main()
