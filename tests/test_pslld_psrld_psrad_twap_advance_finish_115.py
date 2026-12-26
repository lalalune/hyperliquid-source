#!/usr/bin/env python3
"""PSLLD/PSRLD/PSRAD imm8 (66 0F 72 /6, /2, /4) in node #115 evaluators.

Intel SDM: each 32-bit lane of the xmm register is shifted left
logically, right logically, or right arithmetically by the imm8
count; a count of 32 or more empties logical lanes and sign-fills
arithmetic lanes. Both tools decoded the packed-word siblings
(66 0F 71) but refused 66 0f 72 d0/e0/f0 04 as undecodable. The
bare (MMX), F2/F3, memory-operand and undefined /reg forms stay
refused in these xmm evaluators.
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
DST = 0x800000017FFFFFFF_FFFFFFFF00000002
PSLLD4 = 0x00000010FFFFFFF0FFFFFFF000000020
PSRLD4 = 0x0800000007FFFFFF0FFFFFFF00000000
PSRAD4 = 0xF800000007FFFFFFFFFFFFFF00000000
PSRAD_BIG = 0xFFFFFFFF00000000FFFFFFFF00000000
PSLLW4 = 0x00000010FFF0FFF0FFF0FFF000000020


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, xmm=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class PslldPsrldPsrad(unittest.TestCase):
    def test_dword_lane_shifts_by_four(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f72f004", xmm={0: DST, 1: DST})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], PSLLD4)
            self.assertEqual(mach.xmm[1], DST)
            mach, nxt = run(mod, "660f72d004", xmm={0: DST})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], PSRLD4)
            mach, nxt = run(mod, "660f72e004", xmm={0: DST})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], PSRAD4)

    def test_oversized_counts_and_extended_register(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660f72f020", xmm={0: DST})  # pslld $32
            self.assertEqual(mach.xmm[0], 0)
            mach, _ = run(mod, "660f72d0ff", xmm={0: DST})  # psrld $255
            self.assertEqual(mach.xmm[0], 0)
            mach, _ = run(mod, "660f72e0ff", xmm={0: DST})  # psrad $255
            self.assertEqual(mach.xmm[0], PSRAD_BIG)
            mach, nxt = run(mod, "66410f72f004", xmm={8: DST})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[8], PSLLD4)

    def test_word_sibling_and_refused_forms(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660f71f004", xmm={0: DST})  # psllw $4
            self.assertEqual(mach.xmm[0], PSLLW4)
            for bad in ("0f72f004", "f3660f72f004", "f2660f72f004",
                        "660f72f804", "660f72c004", "660f72d804",
                        "660f72e804", "660f72f004".replace("f0", "30")):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: DST})


if __name__ == "__main__":
    unittest.main()
