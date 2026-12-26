#!/usr/bin/env python3
"""PHMINPOSUW (66 0F 38 41) in node #115 evaluators.

Intel SDM: PHMINPOSUW writes the smallest unsigned word of the
source to destination bits 15:0, the index of its first occurrence
to bits 18:16, and zeroes the rest. Both tools decoded the sibling
word forms PCMPGTW (66 0F 65) and PACKUSWB (66 0F 67) but refused
66 0f 38 41 c1 (phminposuw %xmm1,%xmm0) as undecodable. The bare
and F2/F3 forms stay refused.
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
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load("transport_peer_json_115"), load("transport_hpack_decode_115"))


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def pack(words):
    return sum(word << (16 * i) for i, word in enumerate(words))


def run(mod, hexcode, xmm=None, regs=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Phminposuw(unittest.TestCase):
    def test_minimum_and_first_index(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f3841c1", xmm={
                0: (1 << 128) - 1,
                1: pack([9, 3, 7, 3, 0xFFFF, 0x8000, 4, 8])})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], 3 | 1 << 16)  # first 3 wins
            mach, _ = run(mod, "660f3841c1", xmm={
                1: pack([0xFFFF] * 7 + [0xFFFE])})
            self.assertEqual(mach.xmm[0], 0xFFFE | 7 << 16)
            mach, _ = run(mod, "660f3841c1", xmm={1: pack([0] * 8)})
            self.assertEqual(mach.xmm[0], 0)
            # Unsigned: 0x0001 beats 0x8000/0xFFFF.
            mach, _ = run(mod, "660f3841c1", xmm={
                1: pack([0x8000, 0xFFFF, 1, 2, 3, 4, 5, 6])})
            self.assertEqual(mach.xmm[0], 1 | 2 << 16)

    def test_memory_and_extended_registers(self):
        for mod in TOOLS:
            code = bytes.fromhex("660f384108") + b"\x90" * 16
            mach = mod.Machine(FakeImage(code))
            mach.memory.write(mod.HEAP_BASE, 16,
                              pack([5, 4, 3, 2, 1, 2, 3, 4]))
            mach.regs[0] = mod.HEAP_BASE
            mach.step(mod.decode(mach.read_code, 0x1000))
            self.assertEqual(mach.xmm[1], 1 | 4 << 16)
            mach, nxt = run(mod, "66440f3841c1", xmm={
                1: pack([8, 7, 6, 5, 4, 3, 2, 1])})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[8], 1 | 7 << 16)
            mach, _ = run(mod, "66410f3841c8", xmm={
                8: pack([8, 7, 6, 5, 4, 3, 2, 1])})
            self.assertEqual(mach.xmm[1], 1 | 7 << 16)

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660f65c1", xmm={
                0: pack([2, 0xFFFF] + [0] * 6),
                1: pack([1, 1] + [0] * 6)})
            self.assertEqual(mach.xmm[0] & 0xFFFFFFFF, 0x0000FFFF)
            mach, _ = run(mod, "660fd7c1", xmm={1: (1 << 127) | (1 << 7)})
            self.assertEqual(mach.regs[0], (1 << 15) | 1)  # pmovmskb
            for bad in ("0f3841c1", "f2660f3841c1", "f3660f3841c1",
                        "660f3842c1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: 1, 1: 1})


if __name__ == "__main__":
    unittest.main()
