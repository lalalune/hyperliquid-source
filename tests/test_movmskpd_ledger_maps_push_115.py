#!/usr/bin/env python3
"""MOVMSKPD (66 0F 50) in two ledger #115 tools.

Both interpreters decode and execute the byte-mask sibling PMOVMSKB
(66 0F D7), but MOVMSKPD fell through to "unlisted opcode 0f 50".
It copies the sign bits of the two double lanes of an xmm register
into bits 0/1 of a GPR (r32, or r64 with REX.W), zeroing the rest;
the source is register-only and EFLAGS are untouched. Bare 0F 50
(MOVMSKPS) and the invalid F2/F3 forms stay unlisted.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]


def run(module, code, lo=0, hi=0):
    insn = module.decode_one(code, 0, 0x1000)
    machine = module.Machine(None, [insn])
    machine.xmm[1] = [lo, hi]
    machine.xmm[2] = [lo, hi]
    machine.xmm[10] = [lo, hi]
    for r in (1, 2, 9):
        machine.regs[r] = 0xDEADBEEFCAFEBABE
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    machine.do_sse(insn)
    return machine, insn


class MovmskpdTest(unittest.TestCase):
    def test_sibling_pmovmskb_runs(self):
        for module in MODULES:
            # 66 0f d7 ca = pmovmskb ecx, xmm2; byte 15 sign set only
            m, insn = run(module, bytes.fromhex("660fd7ca"),
                          lo=0x7F7F7F7F7F7F7F7F, hi=0xFF7F7F7F7F7F7F7F)
            self.assertEqual(insn.op, "pmovmskb")
            self.assertEqual(m.regs[1], 0x8000)

    def test_sign_bits_both_lanes(self):
        for module in MODULES:
            # 66 0f 50 ca = movmskpd ecx, xmm2
            for lo, hi, want in [(0, 0, 0), (1 << 63, 0, 1),
                                 (0, 1 << 63, 2), ((1 << 63) | 5,
                                                    (1 << 63) | 7, 3),
                                 ((1 << 63) - 1, (1 << 63) - 1, 0)]:
                m, insn = run(module, bytes.fromhex("660f50ca"), lo, hi)
                self.assertEqual(insn.op, "movmskpd")
                self.assertEqual(m.regs[1], want)  # zero-extended r32
                self.assertEqual(m.xmm[2], [lo, hi])  # source untouched
                self.assertTrue(m.cf and m.zf and m.sf)
                self.assertFalse(m.of or m.pf)

    def test_rexw_and_rexr(self):
        for module in MODULES:
            # 66 48 0f 50 d1 = movmskpd rdx, xmm1 (REX.W)
            m, insn = run(module, bytes.fromhex("66480f50d1"),
                          lo=1 << 63, hi=0)
            self.assertEqual(insn.ops[0], ("r", 2, 64))
            self.assertEqual(m.regs[2], 1)
            # 66 44 0f 50 ca = movmskpd r9d, xmm2 (REX.R)
            m, insn = run(module, bytes.fromhex("66440f50ca"),
                          lo=0, hi=1 << 63)
            self.assertEqual(insn.ops[0], ("r", 9, 32))
            self.assertEqual(m.regs[9], 2)
            # 66 41 0f 50 d2 = movmskpd edx, xmm10 (REX.B source)
            m, insn = run(module, bytes.fromhex("66410f50d2"),
                          lo=1 << 63, hi=1 << 63)
            self.assertEqual(insn.ops[1], ("x", 10))
            self.assertEqual(m.regs[2], 3)

    def test_bare_and_rep_forms_rejected(self):
        for module in MODULES:
            for code in ("0f50ca", "f20f50ca", "f30f50ca", "660f5000"):
                with self.assertRaises(module.EvidenceError, msg=code):
                    module.decode_one(bytes.fromhex(code), 0, 0x1000)


if __name__ == "__main__":
    unittest.main()
