#!/usr/bin/env python3
"""Undefined AF after shifts in ledger-maps / ledger-push (#115).

Shifts occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
ledger_maps_115 find_a 0x3ee6280..0x3ee63bc has 48c1e839
(shr rax, 57) at 0x3ee6287 and 48c1e708 (shl rdi, 8) at
0x3ee630b; ledger_push_115 push_a 0x3ec8b70..0x3ec8f88 has
48c1e939 (shr rcx, 57) at 0x3ec8cba and 48c1e003 (shl rax, 3)
at 0x3ec8cda.
For SHL/SHR/SAR with a nonzero masked count, AF is architecturally
undefined (Intel SDM); a zero count leaves every flag unchanged
and rotates do not affect AF. Both interpreters never initialised
AF in Machine and their shift handlers left any previous AF in
place, so stale/uninitialised state survived as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ledger_maps_115 as maps  # noqa: E402
import ledger_push_115 as push  # noqa: E402

MODULES = (maps, push)


def run(mod, machine, codes):
    insns, va = [], 0x1000
    for code in codes:
        raw = bytes.fromhex(code)
        ins = mod.decode_one(raw.ljust(16, b"\x90"), 0, va)
        insns.append(ins)
        va += ins.size
    insns.append(mod.decode_one(b"\xc3" + b"\x90" * 15, 0, va))
    machine.code = {i.va: i for i in insns}
    machine.run(0x1000)
    return machine


def machine(mod, value=0x8000000000000001):
    m = mod.Machine(None, [])
    m.regs[mod.R['rax']] = value
    m.regs[mod.R['rcx']] = 4
    m.regs[mod.R['rdi']] = 0x1234
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.af = True
    return m


class ShiftUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None, []).af, False, mod.__name__)

    def test_shl_shr_sar_poison_af(self):
        for mod in MODULES:
            for code in ("48c1e708",   # shl rdi, 8 (pinned, maps)
                         "48c1e003",   # shl rax, 3 (pinned, push)
                         "48c1e839",   # shr rax, 57 (pinned, maps)
                         "48c1e939",   # shr rcx, 57 (pinned, push)
                         "48c1f804",   # sar rax, 4
                         "48d3e0"):    # shl rax, cl (cl=4)
                m = run(mod, machine(mod), [code])
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_zero_count_and_rotate_keep_af(self):
        for mod in MODULES:
            m = run(mod, machine(mod), ["48c1e000"])  # shl rax, 0
            self.assertIs(m.af, True, mod.__name__)
            m = run(mod, machine(mod), ["48c1c003"])  # rol rax, 3
            self.assertIs(m.af, True, mod.__name__)

    def test_add_cmp_define_af_after_shift(self):
        for mod in MODULES:
            m = machine(mod, value=1)
            run(mod, m, ["48c1e001"])       # shl rax, 1 -> af poisoned
            self.assertIsNone(m.af, mod.__name__)
            m.regs[mod.R['rax']] = 1
            run(mod, m, ["4883c00f"])       # add rax, 15: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m = run(mod, machine(mod, value=0x10), ["4883f801"])  # cmp 1
            self.assertIs(m.af, True, mod.__name__)
            m = run(mod, machine(mod, value=0x11), ["4883f801"])
            self.assertIs(m.af, False, mod.__name__)

    def test_cond_halts_on_poisoned_flag(self):
        for mod in MODULES:
            m = machine(mod)
            m.of = None
            with self.assertRaises(mod.Unmodelled, msg=mod.__name__):
                m.cond('o')   # jo reads OF
            self.assertTrue(m.cond('e'))  # je reads ZF, still defined


if __name__ == "__main__":
    unittest.main()
