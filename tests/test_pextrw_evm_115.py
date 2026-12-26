#!/usr/bin/env python3
"""PEXTRW (66 0F C5 /r ib) in the evm-bn254-precompiles and
evm-tx-rmp-structs x86 interpreters (node #115): extract one 16-bit
word of an xmm register into a general-purpose register, zero-extended.
The source is register-only; bare/F2/F3 forms fail closed."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_bn254_precompiles_115 as bn  # noqa: E402
import evm_tx_rmp_structs_115 as tx  # noqa: E402

CODE = 0x100000
VALUE = 0xFFEEDDCCBBAA99887766554433221100
MODULES = (bn, tx)


class Image:
    def __init__(self, code):
        self.blob = code + b"\xc3" + bytes(64)
        self.relative = {}

    def code(self, va, size):
        return (self.blob + bytes(32))[:size]

    def section_of(self, va):
        return (None, None)

    def read(self, va, size):
        return bytes(size)


def run(mod, code, xmm=None, regs=None):
    cls = mod.TraceMachine if mod is bn else mod.Machine
    m = cls(Image(code))
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.zf = m.sf = m.cf = m.pf = True
    nxt = m.step(CODE)
    return m, nxt


class PextrwTest(unittest.TestCase):
    def test_extract_word_and_flags(self):
        # 66 0f c5 c9 03 : pextrw ecx, xmm1, 3
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                form = mod.decode(bytes.fromhex("660fc5c903") + bytes(11), CODE)
                self.assertEqual(form["op"], 0x0FC5)
                self.assertEqual(form["len"], 5)
                m, nxt = run(mod, bytes.fromhex("660fc5c903"),
                             xmm={1: VALUE}, regs={1: 0xDEADBEEFCAFEBABE})
                self.assertEqual(nxt, CODE + 5)
                self.assertEqual(m.regs[1], 0x7766)  # zero-extended
                self.assertEqual(m.xmm[1], VALUE)
                self.assertTrue(m.zf and m.sf and m.cf and m.pf)

    def test_imm_masked_to_three_bits(self):
        # imm8 0xfb selects word 3, like imm8 3
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, _ = run(mod, bytes.fromhex("660fc5c9fb"), xmm={1: VALUE})
                self.assertEqual(m.regs[1], 0x7766)

    def test_rex_r_and_b(self):
        # 66 45 0f c5 c9 05 : pextrw r9d, xmm9, 5
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, nxt = run(mod, bytes.fromhex("66450fc5c905"),
                             xmm={9: VALUE}, regs={9: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(nxt, CODE + 6)
                self.assertEqual(m.regs[9], 0xBBAA)

    def test_rex_w(self):
        # 66 48 0f c5 c9 07 : pextrw rcx, xmm1, 7
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, _ = run(mod, bytes.fromhex("66480fc5c907"),
                           xmm={1: VALUE}, regs={1: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[1], 0xFFEE)

    def test_memory_source_rejected(self):
        # 66 0f c5 08 03 : pextrw ecx, [rax], 3 is #UD
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.ToolError):
                    run(mod, bytes.fromhex("660fc50803"), xmm={1: VALUE})

    def test_prefix_forms_rejected(self):
        for mod in MODULES:
            for code in ("0fc5c903", "f20fc5c903", "f30fc5c903",
                         "66f20fc5c903", "66f30fc5c903"):
                with self.subTest(mod=mod.__name__, code=code):
                    with self.assertRaises(mod.ToolError):
                        mod.decode(bytes.fromhex(code) + bytes(11), CODE)


if __name__ == "__main__":
    unittest.main()
