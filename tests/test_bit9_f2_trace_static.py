#!/usr/bin/env python3
"""Regression tests for index scale/sign in memory operands."""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "bit9_f2_trace_static",
    os.path.join(ROOT, "tools", "bit9_f2_trace_static.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def region(out_store):
    texts = [
        "movdqa xmm0,XMMWORD PTR [rip+0x0] # 4519c0",
        "movdqa xmm1,XMMWORD PTR [rip+0x0] # 456c50",
        "lea rcx,[rax+0x1]", "lea rcx,[rax+0x2]", "lea rcx,[rax+0x3]",
        "add rax,0x4",
        "movdqa XMMWORD PTR [rdi+0x20],xmm0",
    ]
    texts += ["pshuflw xmm0,xmm1,0xb1"] * 2
    texts += ["pshufhw xmm0,xmm1,0xb1"] * 2
    for shift in ("psrld xmm0,0x14", "pslld xmm0,0xc",
                  "psrld xmm0,0x18", "pslld xmm0,0x8",
                  "psrld xmm0,0x19", "pslld xmm0,0x7"):
        texts += [shift] * 4
    texts += [out_store % (i * 0x10) for i in range(16)]
    return [mod.Insn(0x1000 + i, b"\x90", t) for i, t in enumerate(texts)]


class MemoryOperandTest(unittest.TestCase):
    def test_index_scale_is_kept(self):
        scaled = mod.parse_memory("QWORD PTR [rax+rcx*8+0x10]")
        plain = mod.parse_memory("QWORD PTR [rax+rcx*1+0x10]")
        self.assertEqual(scaled["scale"], 8)
        self.assertEqual(plain["scale"], 1)
        self.assertNotEqual(scaled, plain)

    def test_subtracted_register_is_not_an_index(self):
        self.assertIsNone(mod.parse_memory("QWORD PTR [rax-rcx+0x10]"))
        self.assertIsNone(mod.parse_memory("QWORD PTR [rax-rcx*8]"))

    def test_unknown_scaled_register_is_not_dropped(self):
        self.assertIsNone(mod.parse_memory("QWORD PTR [rax+foo*8]"))
        self.assertIsNone(mod.parse_memory("QWORD PTR [rax+rcx*3]"))

    def test_plain_displacement_control(self):
        mem = mod.parse_memory("XMMWORD PTR [rdi+0x20]")
        self.assertEqual((mem["base"], mem["index"], mem["disp"]),
                         ("rdi", None, 0x20))

    def test_indexed_output_stores_are_not_the_epilogue(self):
        indexed = region("movdqu XMMWORD PTR [rdx+rax+0x%x],xmm0")
        self.assertEqual(mod.classify_clear_region(indexed)["verdict"],
                         "other")
        plain = region("movdqu XMMWORD PTR [rdx+0x%x],xmm0")
        self.assertEqual(mod.classify_clear_region(plain)["verdict"],
                         "same-operation-sse2-form")


if __name__ == "__main__":
    unittest.main()
