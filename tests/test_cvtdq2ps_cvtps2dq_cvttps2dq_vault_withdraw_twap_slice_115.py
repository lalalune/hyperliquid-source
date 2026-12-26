#!/usr/bin/env python3
"""CVTDQ2PS/CVTPS2DQ/CVTTPS2DQ (0F 5B family) in node #115 evaluators.

Intel SDM: CVTDQ2PS (0F 5B) converts four signed dword lanes to
single-precision floats; CVTPS2DQ (66 0F 5B) converts back rounding
to nearest even; CVTTPS2DQ (F3 0F 5B) truncates. NaN, infinity and
overflow give the integer indefinite 0x80000000. CVTPS2DQ assumes
the default MXCSR nearest-even rounding (MXCSR is not modelled);
a combined 66+F3 prefix faults on hardware and stays refused. Both tools decoded
the sibling CVTPS2PD (0F 5A) but refused 0f 5b c1 / 66 0f 5b c1 /
f3 0f 5b c1 as undecodable; the F2 form is invalid and stays refused.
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
INTS = 0x8000000001000001FFFFFFFE00000001
FLOATS = 0xCF0000004B800000C00000003F800000
HALVES = 0x7FC00000C0200000402000003FC00000
ROUNDED = 0x80000000FFFFFFFE0000000200000002
TRUNCATED = 0x80000000FFFFFFFE0000000200000001
SPECIAL = 0x8000000000000000BF8000007F800000
SPECIAL_INT = 0xFFFFFFFF80000000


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


class CvtDqPs(unittest.TestCase):
    def test_dq2ps_and_back(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "0f5bc1", xmm={0: 0, 1: INTS})
            self.assertEqual(nxt, 0x1003)
            self.assertEqual(mach.xmm[0], FLOATS)
            mach, nxt = run(mod, "660f5bc1", xmm={0: 0, 1: HALVES})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], ROUNDED)
            mach, nxt = run(mod, "f30f5bc1", xmm={0: 0, 1: HALVES})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], TRUNCATED)

    def test_m128_special_and_extended_dest(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f5b00", xmm={0: 0}, heap=SPECIAL)
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], SPECIAL_INT)
            mach, nxt = run(mod, "f3440f5bc1", xmm={8: 0, 1: HALVES})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[8], TRUNCATED)

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            mach, _ = run(mod, "0f5ac1", xmm={0: 0, 1: HALVES})
            self.assertNotEqual(mach.xmm[0], 0)
            for bad in ("f20f5bc1", "66f20f5bc1", "66f30f5bc1", "f3660f5bc1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: 0, 1: HALVES})


if __name__ == "__main__":
    unittest.main()
