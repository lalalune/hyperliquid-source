#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in qty-map-entry / twap-advance (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
qty_map_entry_115 body 0x3cd7640..0x3cd7a9f has 20ca (and dl, cl)
at 0x3cd7674, 4885c9 (test rcx, rcx) at 0x3cd7697 and 31c9
(xor ecx, ecx) at 0x3cd76db; twap_advance_115 body
0x5a145d0..0x5a14c29 has 4d85e4 (test r12, r12) at 0x5a14643,
31f6 (xor esi, esi) at 0x5a14664, 4020ce (and sil, cl) at
0x5a14857 and 4809ce (or rsi, rcx) at 0x5a14af0.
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
import qty_map_entry_115 as qty  # noqa: E402
import twap_advance_115 as twap  # noqa: E402

MODULES = (qty, twap)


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
                         "20ca",      # and dl, cl (pinned form, qty)
                         "4809ce"):   # or rsi, rcx (pinned form, twap)
                m = machine(mod)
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

    def test_pushf_popf_round_trip_af(self):
        for mod in MODULES:
            # AF set by add must stack as bit 4 and POPF must load
            # it back over the poison left by xor.
            m = machine(mod, value=1)
            step(mod, m, "4883c00f")     # add rax, 15: AF=True
            self.assertIs(m.af, True, mod.__name__)
            step(mod, m, "9c")           # pushfq
            stacked = m.memory.read(m.regs[mod.RSP], 8)
            self.assertTrue(stacked & 0x10, (mod.__name__, hex(stacked)))
            step(mod, m, "31c0")         # xor eax, eax: AF poisoned
            self.assertIsNone(m.af, mod.__name__)
            step(mod, m, "9d")           # popfq restores AF=True
            self.assertIs(m.af, True, mod.__name__)
            # AF clear stacks as bit 4 = 0 and POPF loads the clear
            # value over a previously set AF.
            m = machine(mod, value=0)
            step(mod, m, "4883c001")     # add rax, 1: AF=False
            self.assertIs(m.af, False, mod.__name__)
            step(mod, m, "9c")           # pushfq
            stacked = m.memory.read(m.regs[mod.RSP], 8)
            self.assertFalse(stacked & 0x10, (mod.__name__, hex(stacked)))
            m.af = True
            step(mod, m, "9d")           # popfq loads AF=False
            self.assertIs(m.af, False, mod.__name__)

    def test_pushf_halts_on_poisoned_af(self):
        for mod in MODULES:
            m = machine(mod, value=1)
            step(mod, m, "31c0")         # xor eax, eax: AF poisoned
            self.assertIsNone(m.af, mod.__name__)
            rsp = m.regs[mod.RSP]
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "9c")       # pushfq reads undefined AF
            self.assertEqual(m.regs[mod.RSP], rsp, mod.__name__)

    def test_condition_halts_on_poisoned_flag(self):
        for mod in MODULES:
            m = machine(mod)
            m.of = None
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.condition(0)   # jo reads OF
            self.assertTrue(m.condition(2))  # je reads ZF, still defined


if __name__ == "__main__":
    unittest.main()
