#!/usr/bin/env python3
"""MUL/IMUL/DIV undefined SF/ZF/PF in bloom-legacy-probe / ledger-push (#115).

Multiplies/divides occur in the bodies both tools model
(bloom_legacy_probe115 hash body 0x61c34a0: 69 c6 93 a7 a4 c6 imul3 at
0x61c34a4, single-probe body 0x612d930: f7 73 14 div at 0x612d95c;
ledger_push_115 push body 0x3ec7a90: 48 6b c5 70 imul at 0x3ec7c6c,
entry body 0x4717fb0: 48 6b c7 70 imul at 0x4718027). For MUL/IMUL only
CF/OF are defined; SF/ZF/PF are undefined (Intel SDM), and DIV defines
no flags at all. Neither interpreter poisoned SF/ZF/PF, so they kept
stale values from before the multiply/divide and a later je/js/jl/
setcc/cmov silently consumed an invented flag value as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bloom_legacy_probe115 as bloom  # noqa: E402
import ledger_push_115 as ledger  # noqa: E402


def bloom_machine(form):
    m = bloom.Machine.__new__(bloom.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.cache = {0x1000: form}
    m.override = {}
    m.sf = m.zf = m.pf = True  # stale values a multiply must not preserve
    m.cf = m.of = True
    return m


def ledger_machine(ins):
    m = ledger.Machine.__new__(ledger.Machine)
    m.regs = [0] * 16
    m.xmm = [[0, 0] for _ in range(16)]
    m.code = {0x1000: ins, 0x1004: ledger.Insn(0x1004, 1, "ret", (), 64, b"\xc3")}
    m.arenas, m.stubs, m.slots, m.seen, m.trace = [], {}, {}, set(), None
    m.sf = m.zf = m.pf = True
    m.cf = m.of = True
    return m


class MulImulUndefSfZfPf(unittest.TestCase):
    def test_bloom_imul3_poisons_sf_zf_pf(self):
        # imul eax, esi, 0xc6a4a793 (the hash-body form), esi = 7
        form = {"op": 0x69, "rex": 0, "size": 32, "len": 6, "reg": 0,
                "rm": ("r", 6), "imm": -0x395b586d}
        m = bloom_machine(form)
        m.regs[6] = 7
        m.step(0x1000)
        self.assertEqual(m.regs[0], (7 * 0xC6A4A793) & 0xFFFFFFFF)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.zf)
        self.assertIsNone(m.pf)
        for code in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
            with self.assertRaises(bloom.ToolError, msg="cc=%d" % code):
                m.cond(code, 0x1006)
        self.assertEqual(m.cond(2, 0x1006), m.cf)   # b: CF only, defined
        self.assertEqual(m.cond(0, 0x1006), m.of)   # o: OF only, defined

    def test_bloom_div_poisons_all_flags(self):
        # div ebx (f7 /6), edx:eax = 100, ebx = 7
        form = {"op": 0xf7, "rex": 0, "size": 32, "len": 2, "reg": 6,
                "rm": ("r", 3)}
        m = bloom_machine(form)
        m.regs[0], m.regs[2], m.regs[3] = 100, 0, 7
        m.step(0x1000)
        self.assertEqual((m.regs[0], m.regs[2]), (14, 2))
        for flag in ("cf", "of", "sf", "zf", "pf"):
            self.assertIsNone(getattr(m, flag), flag)
        for code in range(16):
            with self.assertRaises(bloom.ToolError, msg="cc=%d" % code):
                m.cond(code, 0x1002)

    def test_bloom_mul_poisons_sf_zf_pf(self):
        # mul rcx (48 f7 e1), rax = 10000, rcx = 3
        form = {"op": 0xf7, "rex": 0x48, "size": 64, "len": 3, "reg": 4,
                "rm": ("r", 1)}
        m = bloom_machine(form)
        m.regs[0], m.regs[1] = 10000, 3
        m.step(0x1000)
        self.assertEqual(m.regs[0], 30000)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.zf)
        self.assertIsNone(m.pf)

    def test_ledger_imul_and_mul_poison_sf_zf_pf(self):
        # imul rax, rbp, 0x70 (the push-body form), rbp = 7
        ins = ledger.Insn(0x1000, 4, "imul",
                          (("r", 0, 64), ("r", 5, 64), ("i", 0x70)),
                          64, bytes.fromhex("486bc570"))
        m = ledger_machine(ins)
        m.regs[5] = 7
        m.regs[4] = 0x8000
        m.run(0x1000)
        self.assertEqual(m.regs[0], 7 * 0x70)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.zf)
        self.assertIsNone(m.pf)
        for name in ("e", "ne", "be", "a", "s", "ns", "p", "np",
                     "l", "ge", "le", "g"):
            with self.assertRaises(ledger.Unmodelled, msg=name):
                m.cond(name)
        self.assertFalse(m.cond("b"))    # CF only, defined
        self.assertTrue(m.cond("ae"))
        self.assertFalse(m.cond("o"))    # OF only, defined
        # mul rcx, rax = 10000, rcx = 3
        ins = ledger.Insn(0x1000, 3, "mul", (("r", 1, 64),), 64,
                          bytes.fromhex("48f7e1"))
        m = ledger_machine(ins)
        m.code[0x1003] = ledger.Insn(0x1003, 1, "ret", (), 64, b"\xc3")
        m.regs[0], m.regs[1], m.regs[4] = 10000, 3, 0x8000
        m.run(0x1000)
        self.assertEqual(m.regs[0], 30000)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.zf)
        self.assertIsNone(m.pf)

    def test_cmp_restores_defined_flags(self):
        ins = ledger.Insn(0x1000, 4, "imul",
                          (("r", 0, 64), ("r", 5, 64), ("i", 0x70)),
                          64, bytes.fromhex("486bc570"))
        m = ledger_machine(ins)
        m.regs[5], m.regs[4] = 7, 0x8000
        m.run(0x1000)
        m.nz(0, 64)  # what a following cmp/test computes via nz()
        self.assertIs(m.zf, True)
        self.assertIs(m.sf, False)
        self.assertIs(m.pf, True)
        self.assertTrue(m.cond("e"))
        self.assertFalse(m.cond("s"))


if __name__ == "__main__":
    unittest.main()
