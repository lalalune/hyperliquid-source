#!/usr/bin/env python3
"""TEST r/m8, r8 (84) in the #115 interpreters.

Neither action_tag_tables_115 nor bridge_event_name_codec_115 decoded
84, although both decode the 85 operand-size form.  84 is always the
byte form (66h/REX.W do not widen it): the AND of the two bytes is
discarded, CF/OF clear, ZF/SF follow the result, and no register or
memory byte changes.  Without a REX, reg/rm 4-7 are AH/CH/DH/BH,
which both subsets refuse; with a REX they are spl/bpl/sil/dil.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name in ("elf_index", "fde_extents"):
    stub = types.ModuleType(name)
    stub.sections = lambda blob: []
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TAGS = load("action_tag_tables_115")
BRIDGE = load("bridge_event_name_codec_115")
CODE = 0x100000


class FakeImage:
    def __init__(self, code):
        self.code = code.ljust(0x40, b"\x90")
        self.cache = {}

    def read(self, va, n):
        return self.code[va - CODE:va - CODE + n]


def run_tags(code, regs=None):
    emu = TAGS.Emu(TAGS.Mem(FakeImage(code)))
    emu.rip = CODE
    for i, v in (regs or {}).items():
        emu.r[i] = v
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = 1
    emu.step()
    return emu


def run_bridge(code, regs=None):
    machine = BRIDGE.Machine(FakeImage(code + b"\xc3"), {})
    for i, v in (regs or {}).items():
        machine.regs[i] = v
    machine.cf = machine.of = machine.zf = True
    machine.run(CODE)
    return machine


class TestRm8(unittest.TestCase):
    def test_tags(self):
        # 84 C8: test al, cl -- 0xF0 & 0x0F == 0, upper bits ignored.
        e = run_tags(b"\x84\xc8", {0: 0xDEADBEEF123456F0, 1: 0x0F})
        self.assertEqual((e.zf, e.cf, e.rip), (1, 0, CODE + 2))
        # TEST clears OF and defines SF/PF from the byte result
        # (0x00: SF clear, PF set for even parity), not stale flags.
        self.assertEqual((e.sf, e.of, e.pf), (0, 0, 1))
        self.assertEqual(e.r[0], 0xDEADBEEF123456F0)
        # 48 84 D0: REX.W does not widen; 0x80 & 0x80 != 0.
        e = run_tags(b"\x48\x84\xd0", {0: 0x80, 2: 0xFF80})
        self.assertEqual((e.zf, e.cf, e.rip), (0, 0, CODE + 3))
        # 0x80 result: SF set, OF clear, PF clear (odd parity).
        self.assertEqual((e.sf, e.of, e.pf), (1, 0, 0))
        # 84 E0 without REX is test al, ah: refused, not spl.
        with self.assertRaises(TAGS.Fault):
            run_tags(b"\x84\xe0", {0: 0xFF, 4: 0xFF})
        # 40 84 E0 is test al, spl.
        e = run_tags(b"\x40\x84\xe0", {0: 0x0F, 4: 0xF0})
        self.assertEqual((e.zf, e.cf, e.rip), (1, 0, CODE + 3))

    def test_bridge(self):
        e = run_bridge(b"\x84\xc8", {0: 0xDEADBEEF123456F0, 1: 0x0F})
        self.assertEqual((e.zf, e.sf, e.cf, e.of), (True, False, False, False))
        self.assertEqual(e.regs[0], 0xDEADBEEF123456F0)
        # Sign flag from bit 7 of the byte result.
        e = run_bridge(b"\x66\x84\xd0", {0: 0x80, 2: 0xFF80})
        self.assertEqual((e.zf, e.sf, e.cf, e.of), (False, True, False, False))
        # 84 E8 without REX is test al, ch: refused, not bpl.
        # (bpl, not spl: Machine.run resets rsp/reg 4 to its stack.)
        with self.assertRaises(BRIDGE.Reject):
            run_bridge(b"\x84\xe8", {0: 0xFF, 5: 0xFF})
        # 40 84 E8 is test al, bpl: 0x0F & 0xF0 == 0.
        e = run_bridge(b"\x40\x84\xe8", {0: 0x0F, 5: 0xF0})
        self.assertEqual((e.zf, e.cf, e.of), (True, False, False))


if __name__ == "__main__":
    unittest.main()
