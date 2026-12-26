#!/usr/bin/env python3
"""PSIGNB/PSIGNW/PSIGND (66 0F 38 08/09/0A) in node #115 evaluators.

Intel SDM: each destination byte/word/dword lane is negated when
the matching source xmm/m128 lane is negative, zeroed when it is
zero, and kept when it is positive. Both tools decoded sibling
packed arithmetic (PADDW 66 0F FD) but refused the SSSE3 forms
66 0f 38 08/09/0a c1 as undecodable; bare and F2/F3 forms and
other 0F 38 opcodes stay refused.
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


TOOLS = (load("vault_withdraw_gate_115"), load("twap_slice_115"))
A = 0xFF00807F102030405060708090A0B0C0
S = 0x800100FF7F000180FF01007F800100FF
B = 0x0FF080010F1E2D3C4B5A69788796A5B4
PSIGNB = 0x01000081100030C0B060008070A00040
PSIGNW = 0x0100807F10203040AFA070806F60B0C0
PSIGND = 0xFF7F8110203040AF9F8F806F5F4F40
PADDW = 0x0EF000801F3E5D7C9BBAD9F818365674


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


class PackedSign(unittest.TestCase):
    def test_byte_word_dword_lanes(self):
        for mod in TOOLS:
            for code, want in (("660f3808c1", PSIGNB), ("660f3809c1", PSIGNW),
                               ("660f380ac1", PSIGND)):
                mach, nxt = run(mod, code, xmm={0: A, 1: S})
                self.assertEqual(nxt, 0x1005)
                self.assertEqual(mach.xmm[0], want, code)
                self.assertEqual(mach.xmm[1], S)

    def test_m128_and_extended_dest(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f380800", xmm={0: A}, heap=S)
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], PSIGNB)
            mach, nxt = run(mod, "66440f3809c1", xmm={8: A, 1: S})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[8], PSIGNW)

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660ffdc1", xmm={0: A, 1: B})
            self.assertEqual(mach.xmm[0], PADDW)
            for bad in ("0f3808c1", "f3660f3808c1", "f2660f380ac1",
                        "660f380dc1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: A, 1: S})


if __name__ == "__main__":
    unittest.main()
