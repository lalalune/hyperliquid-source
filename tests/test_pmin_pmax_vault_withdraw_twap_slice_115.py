#!/usr/bin/env python3
"""PMIN/PMAX SB/SD/UW/UD (66 0F 38 38-3F) in node #115 evaluators.

Intel SDM: each byte/word/dword lane keeps the smaller (PMIN) or
larger (PMAX) of the destination and source xmm/m128 lanes, compared
signed for SB/SD and unsigned for UW/UD. Both tools decoded sibling
packed arithmetic (PADDW 66 0F FD) but refused the SSE4.1 forms
66 0f 38 38-3f c1 as undecodable; bare and F2/F3 forms and other
0F 38 opcodes stay refused.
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
B = 0x0FF080010F1E2D3C4B5A69788796A5B4
WANT = {
    "660f3838c1": 0xFFF080010F1E2D3C4B5A69808796A5B4,  # pminsb
    "660f3839c1": 0xFF00807F0F1E2D3C4B5A69788796A5B4,  # pminsd
    "660f383ac1": 0xFF080010F1E2D3C4B5A69788796A5B4,  # pminuw
    "660f383bc1": 0xFF080010F1E2D3C4B5A69788796A5B4,  # pminud
    "660f383cc1": 0xF00807F102030405060707890A0B0C0,   # pmaxsb
    "660f383dc1": 0xFF08001102030405060708090A0B0C0,   # pmaxsd
    "660f383ec1": 0xFF00807F102030405060708090A0B0C0,  # pmaxuw
    "660f383fc1": 0xFF00807F102030405060708090A0B0C0,  # pmaxud
}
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


class PackedMinMax(unittest.TestCase):
    def test_all_eight_forms(self):
        for mod in TOOLS:
            for code, want in WANT.items():
                mach, nxt = run(mod, code, xmm={0: A, 1: B})
                self.assertEqual(nxt, 0x1005)
                self.assertEqual(mach.xmm[0], want, code)
                self.assertEqual(mach.xmm[1], B)

    def test_m128_and_extended_dest(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f383900", xmm={0: A}, heap=B)
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], WANT["660f3839c1"])
            mach, nxt = run(mod, "66440f3839c1", xmm={8: A, 1: B})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[8], WANT["660f3839c1"])

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660ffdc1", xmm={0: A, 1: B})
            self.assertEqual(mach.xmm[0], PADDW)
            for bad in ("0f3839c1", "f3660f3839c1", "f2660f383cc1",
                        "660f3808c1", "660f3840c1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: A, 1: B})


if __name__ == "__main__":
    unittest.main()
