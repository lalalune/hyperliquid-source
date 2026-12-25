#!/usr/bin/env python3
"""POPCNT (F3 0F B8) in the #115 interpreters.

Neither dex_registry_entry_stages_115 nor dex_registry_sub_deployers_115
decoded POPCNT, although both decode the sibling F3-prefixed TZCNT
(F3 0F BC) at every operand width.  POPCNT counts the set bits in the
r/m source within the operand size (66h = 16, plain = 32, REX.W = 64),
zero-extends a 32-bit result, preserves the upper bits of a 16-bit
result, sets ZF exactly when the source is zero and clears CF/OF/SF/PF.
Without the F3 prefix 0F B8 is not POPCNT and stays refused, as does
the F2-prefixed form.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Reject(Exception):
    pass


def _sx(v, bits):
    return v - (1 << bits) if v >> (bits - 1) else v


for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda blob: []
    _stub.eh_frame_records = lambda blob: []
    sys.modules.setdefault(_name, _stub)
_eng = types.ModuleType("hip3_subrecord_helpers_115")
_eng.TARGET = "stub"
_eng.SHA115 = "stub"
_eng.Reject = Reject
_eng.Image = object
_eng.sx = _sx
sys.modules.setdefault("hip3_subrecord_helpers_115", _eng)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = load("dex_registry_entry_stages_115")
SUB = load("dex_registry_sub_deployers_115")
MODULES = (ENTRY, SUB)
CODE = 0x1000
DATA = 0x3000_0000  # scratch window in both tools
PRESET = 0xAABBCCDDEEFF0011


class Image:
    def __init__(self, code):
        self.blob = bytes(code) + b"\x90" * 64
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        if not CODE <= va < CODE + len(self.blob):
            raise Reject("outside fake image")
        return self.blob[va - CODE:va - CODE + n]


def run(module, code, regs=None, mem=None):
    machine = module.Machine(Image(code + b"\xc3"), set(), {}, {}, set())
    for addr, raw in (mem or {}).items():
        machine.poke(addr, raw)
    machine.regs[0] = PRESET  # rax
    machine.regs[3] = DATA    # rbx
    for idx, value in (regs or {}).items():
        machine.regs[idx] = value
    machine.cf = machine.of = machine.sf = machine.pf = True
    machine.zf = True
    machine.run(CODE)
    return machine


class PopcntTest(unittest.TestCase):
    def test_widths_and_flags(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # popcnt eax, ecx: 0x80000001 -> 2, zero-extended.
                m = run(module, bytes.fromhex("f30fb8c1"), regs={1: 0x80000001})
                self.assertEqual(m.regs[0], 2)
                self.assertFalse(m.zf or m.cf or m.of or m.sf or m.pf)
                # popcnt rax, rcx: all 64 bits set -> 64.
                m = run(module, bytes.fromhex("f3480fb8c1"),
                        regs={1: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[0], 64)
                self.assertFalse(m.zf or m.cf or m.of or m.sf or m.pf)
                # popcnt ax, cx (both 66h/F3 orders): only the low
                # 16 source bits count, upper rax bits preserved.
                for code in ("66f30fb8c1", "f3660fb8c1"):
                    m = run(module, bytes.fromhex(code),
                            regs={1: 0xFFFF00FF})
                    self.assertEqual(m.regs[0], (PRESET & ~0xFFFF) | 8)
                    self.assertFalse(m.zf)
                # Zero source at 32 bits: result 0 and ZF set, the
                # other modelled flags still cleared.
                m = run(module, bytes.fromhex("f30fb8c1"), regs={1: 0})
                self.assertEqual(m.regs[0], 0)
                self.assertTrue(m.zf)
                self.assertFalse(m.cf or m.of or m.sf or m.pf)
                # 16-bit zero source with ones above bit 15: ZF set.
                m = run(module, bytes.fromhex("66f30fb8c1"),
                        regs={1: 0xFFFF0000})
                self.assertEqual(m.regs[0], PRESET & ~0xFFFF)
                self.assertTrue(m.zf)

    def test_memory_and_rex(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # popcnt eax, [rbx]: 0x0f0f0f0f -> 16.
                m = run(module, bytes.fromhex("f30fb803"),
                        mem={DATA: (0x0F0F0F0F).to_bytes(4, "little")})
                self.assertEqual(m.regs[0], 16)
                # popcnt rax, [rbx+8]: disp8 form, 0x8000..01 -> 2.
                m = run(module, bytes.fromhex("f3480fb84308"),
                        mem={DATA + 8: (0x8000000000000001).to_bytes(8, "little")})
                self.assertEqual(m.regs[0], 2)
                # popcnt r8d, r9d: REX.R/REX.B, 0x2d -> 4.
                m = run(module, bytes.fromhex("f3450fb8c1"), regs={9: 0x2D})
                self.assertEqual(m.regs[8], 4)
                self.assertEqual(m.regs[0], PRESET)

    def test_refusals_and_tzcnt_control(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # No F3 prefix: 0F B8 is not POPCNT.
                with self.assertRaises(Reject):
                    run(module, bytes.fromhex("0fb8c1"), regs={1: 1})
                # F2 prefix form likewise stays refused.
                with self.assertRaises(Reject):
                    run(module, bytes.fromhex("f20fb8c1"), regs={1: 1})
                # Sibling TZCNT still decodes: tzcnt eax, ecx, 0x10 -> 4.
                m = run(module, bytes.fromhex("f30fbcc1"), regs={1: 0x10})
                self.assertEqual(m.regs[0], 4)
                self.assertFalse(m.cf or m.zf)


if __name__ == "__main__":
    unittest.main()
