#!/usr/bin/env python3
"""PMULHRSW (66 0F 38 0B) in node #115 evaluators.

Intel SDM: each signed word lane is multiplied, and the result is
(((a * b) >> 14) + 1) >> 1 (rounding to nearest of the high half).
Both tools decoded sibling PADDW (66 0F FD) and PCMPGTW (66 0F 65)
but refused 66 0f 38 0b c1 (pmulhrsw %xmm1,%xmm0) as undecodable.
The bare MMX and F2/F3 forms stay refused in these xmm evaluators.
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


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def pack(words):
    return sum((word & 0xFFFF) << (16 * i) for i, word in enumerate(words))


def run(mod, hexcode, xmm=None, regs=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Pmulhrsw(unittest.TestCase):
    def test_rounding_high_multiply(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f380bc1", xmm={
                0: pack([16384, -32768, 32767, 1000, -1, 0, 8192, -16384]),
                1: pack([16384, -32768, 32767, -2000, 32767, 12345, 8192, 16384])})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], pack(
                [8192, -32768, 32766, -61, -1, 0, 2048, -8192]))
            # Source unchanged.
            self.assertEqual(mach.xmm[1], pack(
                [16384, -32768, 32767, -2000, 32767, 12345, 8192, 16384]))

    def test_memory_and_extended_registers(self):
        for mod in TOOLS:
            code = bytes.fromhex("660f380b08") + b"\x90" * 16
            mach = mod.Machine(FakeImage(code))
            mach.xmm[1] = pack([16384] * 8)
            mach.memory.write(mod.HEAP_BASE, 16, pack([16384] * 8))
            mach.regs[0] = mod.HEAP_BASE
            mach.step(mod.decode(mach.read_code, 0x1000))
            self.assertEqual(mach.xmm[1], pack([8192] * 8))
            mach, nxt = run(mod, "66440f380bc1", xmm={
                8: pack([16384] * 8), 1: pack([16384] * 8)})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[8], pack([8192] * 8))
            mach, _ = run(mod, "66410f380bc8", xmm={
                1: pack([16384] * 8), 8: pack([16384] * 8)})
            self.assertEqual(mach.xmm[1], pack([8192] * 8))

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660ffdc1", xmm={
                0: pack([1, 2] + [0] * 6), 1: pack([10, 20] + [0] * 6)})
            self.assertEqual(mach.xmm[0] & 0xFFFFFFFF, pack([11, 22]))
            for bad in ("0f380bc1", "f2660f380bc1", "f3660f380bc1",
                        "660f380cc1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: 1, 1: 1})


if __name__ == "__main__":
    unittest.main()
