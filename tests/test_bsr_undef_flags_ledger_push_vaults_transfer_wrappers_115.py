#!/usr/bin/env python3
"""BSR undefined flags in ledger-push / vaults-transfer-wrappers (#115).

BSR occurs in the pinned bodies of both tools
(ledger_push_115 entries 0x3ed89a0/0x3ee1cc0: 49 0f bd cd bsr rcx, r13
at 0x3ed8a7f/0x3ee1d9f; vaults_transfer_wrappers_115 entry 0x55c6d50:
48 0f bd c8 bsr rcx, rax at 0x55c70d7).
BSR defines only ZF (source == 0); CF, OF, SF, AF and PF are undefined
(Intel SDM). Both interpreters set ZF and left the other flags holding
the previous instruction's values, so a later jb/jo/js/jp/jl/setcc/cmov
or adc/sbb silently consumed stale state as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ledger_push_115 as ledger  # noqa: E402
import vaults_transfer_wrappers_115 as vaults  # noqa: E402

UNDEF = ("cf", "of", "sf", "af", "pf")
BSR_RCX_R13 = "490fbdcd"  # pinned ledger-push bytes


def run_ledger(value):
    ins = ledger.decode_one(bytes.fromhex(BSR_RCX_R13) + b"\xc3", 0, 0x1000)
    ret = ledger.decode_one(b"\xc3", 0, 0x1004)
    machine = ledger.Machine(None, [ins, ret])
    machine.regs[13] = value
    for flag in UNDEF + ("zf",):
        setattr(machine, flag, True)
    machine.run(0x1000)
    return machine


def run_vaults(value):
    machine = vaults.Machine(None)
    machine.regs[13] = value
    machine.regs[vaults.RSP] = vaults.STACK_TOP - 0x100
    for flag in UNDEF + ("zf",):
        setattr(machine, flag, True)
    row = vaults.decode(
        lambda va, n: bytes.fromhex(BSR_RCX_R13).ljust(16, b"\x90")[:n],
        0x1000)
    machine.step(row)
    return machine


RUNNERS = (run_ledger, run_vaults)


class BsrUndefFlags(unittest.TestCase):
    def test_zf_defined_undef_flags_poisoned_both(self):
        for run in RUNNERS:
            m = run(0x10)
            self.assertEqual(m.regs[1], 4, run.__name__)
            self.assertFalse(m.zf, run.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (run.__name__, flag))
            m = run(0)
            self.assertTrue(m.zf, run.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (run.__name__, flag))
            m = run(1)
            self.assertEqual(m.regs[1], 0, run.__name__)
            self.assertFalse(m.zf, run.__name__)

    def test_undef_flag_conditions_fail_closed_zf_works_both(self):
        m = run_ledger(0x10)
        self.assertFalse(m.cond("e"))
        self.assertTrue(m.cond("ne"))
        for name in ("o", "b", "ae", "be", "a", "s", "p", "l", "ge", "le"):
            with self.assertRaises(ledger.Unmodelled, msg=name):
                m.cond(name)
        m = run_vaults(0x10)
        self.assertFalse(m.condition(4))  # je: ZF defined
        self.assertTrue(m.condition(5))   # jne
        for code in (0, 2, 6, 8, 10, 12, 14):  # jo/jb/jbe/js/jp/jl/jle
            with self.assertRaises(vaults.Halt, msg="cc=%d" % code):
                m.condition(code)

    def test_adc_on_undef_cf_fails_closed_both(self):
        m = run_vaults(0x10)
        row = vaults.decode(
            lambda va, n: bytes.fromhex("4811c0").ljust(16, b"\x90")[:n],
            0x1000)  # adc rax, rax
        with self.assertRaises(vaults.Halt):
            m.step(row)
        ins = ledger.decode_one(bytes.fromhex("4811c0") + b"\xc3", 0, 0x1000)
        ret = ledger.decode_one(b"\xc3", 0, 0x1003)
        m = run_ledger(0x10)
        m.code = {ins.va: ins, ret.va: ret}
        with self.assertRaises(ledger.Unmodelled):
            m.run(0x1000)

    def test_later_cmp_restores_defined_flags_both(self):
        m = run_vaults(0x10)
        row = vaults.decode(
            lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
            0x1000)  # cmp rax, rax
        m.step(row)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        self.assertIs(m.sf, False)
        self.assertIs(m.zf, True)
        self.assertIs(m.pf, True)
        self.assertTrue(m.condition(4))  # je
        ins = ledger.decode_one(bytes.fromhex("4839c0") + b"\xc3", 0, 0x1000)
        ret = ledger.decode_one(b"\xc3", 0, 0x1003)
        m = run_ledger(0x10)
        m.code = {ins.va: ins, ret.va: ret}
        m.run(0x1000)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        self.assertIs(m.sf, False)
        self.assertIs(m.zf, True)
        self.assertIs(m.pf, True)
        self.assertTrue(m.cond("e"))


if __name__ == "__main__":
    unittest.main()
