#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in ledger-maps / ledger-push (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
ledger_maps_115 hash20 body 0x4717440..0x47175ab has 4831f9
(xor rcx, rdi) at 0x4717451 and 480b7c2438 (or rdi, [rsp+0x38]) at
0x47174c2, and its entry body 0x4717c50..0x4717d2c has 4885f6
(test rsi, rsi) at 0x4717c5d; ledger_push_115 push_a body
0x3ec8b70..0x3ec8f88 has 31d2 (xor edx, edx) at 0x3ec8bac,
4821c8 (and rax, rcx) at 0x3ec8bc0 and 4885f6 (test rsi, rsi) at
0x3ec8c20.
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from
the result and AF is architecturally undefined (Intel SDM). Both
interpreters never initialised AF in Machine and the logic/test
paths left any previous AF in place, so stale/uninitialised state
survived as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ledger_maps_115 as maps  # noqa: E402
import ledger_push_115 as push  # noqa: E402

MODULES = (maps, push)


def machine(mod, value=0xF0F0F0F0F0F0F0F0):
    m = mod.Machine(None, [])
    m.regs[0] = value
    m.regs[1] = 0x0F0F0F0F0F0F0F0F
    m.regs[4] = 0x7FF000000 - 0x100
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.af = True
    return m


def alu(mod, m, op, a=0, b=1):
    ins = mod.Insn(0x1000, 3, op, (('r', a, 64), ('r', b, 64)), 64, b'')
    m.alu(op, ins)


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None, []).af, False, mod.__name__)

    def test_and_or_xor_test_poison_af(self):
        for mod in MODULES:
            for op in ('and', 'or', 'xor'):
                m = machine(mod)
                alu(mod, m, op)
                self.assertIsNone(m.af, (mod.__name__, op))
                self.assertIs(m.cf, False, (mod.__name__, op))
                self.assertIs(m.of, False, (mod.__name__, op))
            m = machine(mod)
            test = mod.Insn(0x1000, 3, 'test', (('r', 6, 64), ('r', 6, 64)), 64, b'')
            ret = mod.Insn(0x1003, 1, 'ret', (), 64, b'')
            m.code = {0x1000: test, 0x1003: ret}
            m.regs[6] = 0x1234
            m.run(0x1000)
            self.assertIsNone(m.af, mod.__name__)

    def test_add_cmp_define_af_after_logic(self):
        for mod in MODULES:
            m = machine(mod, value=1)
            alu(mod, m, 'xor', a=0, b=0)
            self.assertIsNone(m.af, mod.__name__)
            m.regs[0] = 1
            m.regs[1] = 15
            alu(mod, m, 'add')  # nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m = machine(mod, value=0x10)
            m.regs[1] = 1
            alu(mod, m, 'cmp')  # nibble borrow
            self.assertIs(m.af, True, mod.__name__)
            m = machine(mod, value=0x11)
            m.regs[1] = 1
            alu(mod, m, 'cmp')  # no borrow
            self.assertIs(m.af, False, mod.__name__)

    def test_cond_halts_on_poisoned_flag(self):
        for mod in MODULES:
            m = machine(mod)
            m.of = None
            with self.assertRaises(mod.Unmodelled, msg=mod.__name__):
                m.cond('o')  # jo reads OF
            self.assertTrue(m.cond('e'))  # je reads ZF, still defined


if __name__ == "__main__":
    unittest.main()
