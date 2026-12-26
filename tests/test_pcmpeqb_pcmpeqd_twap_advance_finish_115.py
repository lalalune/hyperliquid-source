#!/usr/bin/env python3
"""PCMPEQB/PCMPEQD (66 0F 74/76) in node #115 evaluators.

Intel SDM: each byte (PCMPEQB) or doubleword (PCMPEQD) lane of the
destination is compared for equality with the matching lane of the
source xmm/m128 operand; equal lanes become all-ones, unequal lanes
become zero. Both tools decoded the packed-word sibling PCMPEQW
(66 0F 75) but refused 66 0f 74 c1 / 66 0f 76 c1 as undecodable.
The bare (MMX) and F2/F3 forms stay refused in these xmm evaluators.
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


TOOLS = (load("twap_advance_115"), load("twap_finish_115"))
DST = 0xFF7F0102030405060708090A0B0C0D0E
SRC = 0xFF800102FF0405060708090AFF0C0D00
EQB = 0xFF00FFFF00FFFFFFFFFFFFFF00FFFF00
EQW = 0xFFFF0000FFFFFFFFFFFF00000000
EQD = 0xFFFFFFFF00000000


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, xmm=None, heap=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    if heap is not None:
        mach.regs[0] = mod.HEAP_BASE
        mach.memory.heap[:16] = heap.to_bytes(16, "little")
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Pcmpeq(unittest.TestCase):
    def test_byte_and_dword_equality_lanes(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f74c1", xmm={0: DST, 1: SRC})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], EQB)
            self.assertEqual(mach.xmm[1], SRC)
            mach, nxt = run(mod, "660f76c1", xmm={0: DST, 1: SRC})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], EQD)

    def test_m128_source_and_extended_dest(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f7400", xmm={0: DST}, heap=SRC)
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], EQB)
            mach, nxt = run(mod, "66440f76c1", xmm={8: DST, 1: SRC})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[8], EQD)

    def test_pcmpeqw_sibling_and_refused_forms(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660f75c1", xmm={0: DST, 1: SRC})
            self.assertEqual(mach.xmm[0], EQW)
            for bad in ("0f74c1", "0f76c1", "f3660f74c1", "f2660f76c1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: DST, 1: SRC})


if __name__ == "__main__":
    unittest.main()
