#!/usr/bin/env python3
"""PMULHUW/PMULHW (66 0F E4/E5) in node #115 evaluators.

Intel SDM: each 16-bit lane of the destination is multiplied by the
matching lane of the source xmm/m128 operand and the high 16 bits of
each 32-bit product are stored back; PMULHUW treats lanes as unsigned,
PMULHW as signed. Both tools decoded the packed-word sibling PADDW
(66 0F FD) but refused 66 0f e4 c1 / 66 0f e5 c1 as undecodable. The
bare (MMX) and F2/F3 forms stay refused in these xmm evaluators.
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
DST = 0x00007FFFFF001234000240008000FFFF
SRC = 0xFFFF00021000100080004000FFFFFFFF
UW = 0x000000000FF00123000110007FFFFFFE
HW = 0x00000000FFF00123FFFF100000000000
PADDW = 0xFFFF80010F002234800280007FFFFFFE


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


class Pmulh(unittest.TestCase):
    def test_unsigned_and_signed_high_words(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660fe4c1", xmm={0: DST, 1: SRC})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], UW)
            mach, nxt = run(mod, "660fe5c1", xmm={0: DST, 1: SRC})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], HW)

    def test_m128_source_and_extended_dest(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660fe400", xmm={0: DST}, heap=SRC)
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], UW)
            mach, nxt = run(mod, "66440fe5c1", xmm={8: DST, 1: SRC})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[8], HW)

    def test_paddw_sibling_and_refused_forms(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660ffdc1", xmm={0: DST, 1: SRC})
            self.assertEqual(mach.xmm[0], PADDW)
            for bad in ("0fe4c1", "0fe5c1", "f3660fe4c1", "f2660fe5c1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: DST, 1: SRC})


if __name__ == "__main__":
    unittest.main()
