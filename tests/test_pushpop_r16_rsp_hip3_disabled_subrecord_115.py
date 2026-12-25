#!/usr/bin/env python3
"""Regression tests for node #115 push/pop defects in two HIP-3 tools.

hip3_disabled_state_codec_115 and hip3_subrecord_helpers_115 both modelled
every push/pop as an 8-byte slot: 66 50 (push ax) / 66 58 (pop ax) moved
8 bytes and pop r16 clobbered the destination's upper 48 bits.  PUSH RSP
(54) stored the post-decrement value instead of the pre-decrement one,
and POP RSP (5c) ended at popped+8 instead of the popped value.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


disabled = load("hip3_disabled_state_codec_115")
subrecord = load("hip3_subrecord_helpers_115")
ENTRY = 0x400000


class StubImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - ENTRY
        return self.code[off:off + n].ljust(n, b"\xcc")


def run(mod, hexcode, regs=None):
    m = mod.Machine(StubImage(bytes.fromhex(hexcode)), {})
    for i, v in (regs or {}).items():
        m.regs[i] = v
    m.run(ENTRY)  # rsp starts at STACK_TOP-8, sentinel at [rsp]
    return m


class PushPop(unittest.TestCase):
    def check(self, mod):
        rsp0 = mod.STACK_TOP - 8
        # push ax / pop cx: 2-byte slot, upper 48 bits of rcx preserved
        m = run(mod, "66506659c3", {0: 0x1122334455667788, 1: 0xAABBCCDDEEFF0011})
        self.assertEqual(m.regs[1], 0xAABBCCDDEEFF7788)
        # push sp / pop rax: stored value is the pre-decrement sp
        m = run(mod, "66546658c3", {0: 0x1122334455667788})
        self.assertEqual(m.regs[0], 0x1122334455660000 | (rsp0 & 0xFFFF))
        # push rsp / pop rax: pre-decrement rsp, full 8 bytes
        m = run(mod, "5458c3")
        self.assertEqual(m.regs[0], rsp0)
        # push rax (=rsp0) / pop rsp / ret: rsp ends at the popped value,
        # so ret reads the sentinel at rsp0 and the stack balances
        run(mod, "505cc3", {0: rsp0})
        # push/pop r64 control
        m = run(mod, "5059c3", {0: 0x1122334455667788})
        self.assertEqual(m.regs[1], 0x1122334455667788)

    def test_disabled_state_codec(self):
        self.check(disabled)

    def test_subrecord_helpers(self):
        self.check(subrecord)


if __name__ == "__main__":
    unittest.main()
