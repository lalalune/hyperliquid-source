#!/usr/bin/env python3
"""Regression tests for the scalar-hex verdict rule."""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "bit9_f3_trace_static",
    os.path.join(ROOT, "tools", "bit9_f3_trace_static.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)
TABLE = 0x4519C0


def region(stores, shift="shr"):
    texts = ["lea rax,[rip+0x0] # 4519c0", "and ecx,0xf",
             "%s edx,4" % shift,
             "movzx ecx,BYTE PTR [rax+rcx]",
             "movzx edx,BYTE PTR [rax+rdx]"] + stores
    return [mod.Insn(0x1000 + i, b"\x90", t) for i, t in enumerate(texts)]


HI = ["mov BYTE PTR [rdi],dl", "mov BYTE PTR [rdi+0x1],cl"]
LO = ["mov BYTE PTR [rdi],cl", "mov BYTE PTR [rdi+0x1],dl"]


class VerdictTest(unittest.TestCase):
    def test_hi_first_stores_are_scalar_form(self):
        result = mod.classify_region(region(HI), TABLE, [])
        self.assertEqual(result["verdict"], "scalar-hex-table")
        self.assertEqual(result["nibble_order"], "hi-first")

    def test_lo_first_stores_are_not_scalar_form(self):
        result = mod.classify_region(region(LO), TABLE, [])
        self.assertEqual(result["nibble_order"], "lo-first")
        self.assertEqual(result["verdict"], "other")

    def test_lookups_without_stores_are_not_scalar_form(self):
        result = mod.classify_region(region([]), TABLE, [])
        self.assertEqual(result["byte_stores"], 0)
        self.assertEqual(result["verdict"], "other")

    def test_sar_is_not_shr(self):
        result = mod.classify_region(region(HI, shift="sar"), TABLE, [])
        self.assertEqual(result["shr_4"], 0)
        self.assertEqual(result["verdict"], "other")


if __name__ == "__main__":
    unittest.main()
