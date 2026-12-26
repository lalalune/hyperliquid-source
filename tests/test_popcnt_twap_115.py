#!/usr/bin/env python3
"""POPCNT (F3 0F B8) in the node #115 TWAP evaluators.

Intel SDM: POPCNT r16/32/64, r/m16/32/64 counts the set bits of the
source at the operand width.  ZF is set iff the source is zero;
CF/OF/SF/AF/PF are cleared.  F3 is mandatory -- 0F B8 without it is
not POPCNT.  Both tools used to raise "undecodable opcode 0xb8" for
every POPCNT form, although sibling #115 evaluators decode it.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_name)
    _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("twap_advance_115"), load("twap_finish_115")]


class FakeMemory:
    def __init__(self, words):
        self.words = words

    def read(self, addr, width):
        return self.words[addr] & ((1 << (8 * width)) - 1)

    def write(self, addr, width, value):
        self.words[addr] = value


def run(module, hexcode, regs=None, memory=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = module.decode(lambda va, n: code[:n], 0x1000)
    mach = module.Machine.__new__(module.Machine)
    mach.regs = [0] * 16
    for reg, value in (regs or {}).items():
        mach.regs[reg] = value
    mach.memory = FakeMemory(memory or {})
    mach.cf = mach.of = mach.sf = mach.zf = mach.pf = True  # stale preset
    mach.step(row)
    return mach


class Popcnt(unittest.TestCase):
    def test_popcnt32_counts_low_dword_and_clears_flags(self):
        for module in MODULES:
            # popcnt eax, eax with upper bits set: only the low
            # dword counts, and the 32-bit result zero-extends.
            mach = run(module, "f30fb8c0", {module.RAX: 0xFFFFFFFF0000000F})
            self.assertEqual(mach.regs[module.RAX], 4, module.__name__)
            self.assertFalse(mach.cf or mach.of or mach.sf or mach.pf or mach.zf,
                             module.__name__)

    def test_popcnt_zero_sets_zf(self):
        for module in MODULES:
            mach = run(module, "f30fb8c0", {module.RAX: 0xFFFFFFFF00000000})
            self.assertEqual(mach.regs[module.RAX], 0, module.__name__)
            self.assertTrue(mach.zf, module.__name__)
            self.assertFalse(mach.cf or mach.of or mach.sf or mach.pf,
                             module.__name__)

    def test_popcnt16_preserves_upper_bits(self):
        for module in MODULES:
            # 66 f3 0f b8 c0: popcnt ax, ax; 0xDEF0 has 10 bits set.
            mach = run(module, "66f30fb8c0", {module.RAX: 0x123456789ABCDEF0})
            self.assertEqual(mach.regs[module.RAX], 0x123456789ABC000A,
                             module.__name__)
            self.assertFalse(mach.zf, module.__name__)

    def test_popcnt64_and_rex_r_destination(self):
        for module in MODULES:
            mach = run(module, "f3480fb8c0", {module.RAX: 0xFFFFFFFFFFFFFFFF})
            self.assertEqual(mach.regs[module.RAX], 64, module.__name__)
            # f3 4c 0f b8 c0: popcnt r8, rax
            mach = run(module, "f34c0fb8c0", {module.RAX: 0x8000000000000001})
            self.assertEqual(mach.regs[8], 2, module.__name__)
            self.assertEqual(mach.regs[module.RAX], 0x8000000000000001,
                             module.__name__)

    def test_popcnt_memory_source(self):
        for module in MODULES:
            # f3 0f b8 03: popcnt eax, dword [rbx]
            mach = run(module, "f30fb803", {module.RBX: 0x2000},
                       memory={0x2000: 0xF0F0F0F0})
            self.assertEqual(mach.regs[module.RAX], 16, module.__name__)

    def test_0fb8_without_f3_is_not_popcnt(self):
        for module in MODULES:
            for hexcode in ("0fb8c0", "f20fb8c0"):
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hexcode)):
                    module.decode(lambda va, n: code[:n], 0x1000)


if __name__ == "__main__":
    unittest.main()
