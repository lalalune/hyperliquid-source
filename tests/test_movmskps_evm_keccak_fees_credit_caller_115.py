#!/usr/bin/env python3
"""MOVMSKPS (0F 50) in node #115 evaluators.

Intel SDM: MOVMSKPS extracts the sign bits of the four packed
single-precision lanes of the source XMM register into the low
four bits of the destination general-purpose register (the rest of
the destination is zeroed). Both tools decoded the sibling
MOVMSKPD (66 0F 50) but refused 0f 50 ca (movmskps %xmm2,%ecx) as
undecodable. The F2/F3 forms and a memory source stay refused.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents", "token_decimal_scaling_115"):
    _m = types.ModuleType(_name)
    _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load("evm_keccak_ripemd_115"), load("fees_credit_caller_115"))


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, xmm=None, regs=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    row = mod.decode(mach.read_code, 0x1000)
    return mach, row, mach.step(row)


class Movmskps(unittest.TestCase):
    def test_sign_bits_each_lane(self):
        for mod in TOOLS:
            # No sign bits, then each lane alone, then all four; the
            # non-sign bits must not leak into the mask and the
            # destination's upper half is zeroed.
            cases = [(0x7FFFFFFF7FFFFFFF7FFFFFFF7FFFFFFF, 0),
                     (1 << 31, 1), (1 << 63, 2), (1 << 95, 4), (1 << 127, 8),
                     ((1 << 127) | (1 << 95) | (1 << 63) | (1 << 31), 15),
                     ((1 << 127) | (1 << 31) | 0x12345678, 9)]
            for value, mask in cases:
                mach, row, nxt = run(mod, "0f50ca", xmm={2: value},
                                     regs={1: 0xDEADBEEFCAFEBABE})
                self.assertEqual((row.op, nxt), ("movmskps", 0x1003))
                self.assertEqual(mach.regs[1], mask)
                self.assertEqual(mach.xmm[2], value)

    def test_extended_registers_and_flags(self):
        for mod in TOOLS:
            # REX.R: movmskps %xmm2,%r9d; REX.B: movmskps %xmm8,%edx.
            mach, _, nxt = run(mod, "440f50ca", xmm={2: (1 << 95) | (1 << 31)},
                               regs={9: 0xFFFFFFFFFFFFFFFF})
            self.assertEqual((nxt, mach.regs[9]), (0x1004, 0b0101))
            mach, _, nxt = run(mod, "410f50d0", xmm={8: (1 << 127) | (1 << 63)})
            self.assertEqual((nxt, mach.regs[2]), (0x1004, 0b1010))
            # Flags are untouched.
            code = bytes.fromhex("0f50ca") + b"\x90" * 16
            mach = mod.Machine(FakeImage(code))
            mach.xmm[2] = 1 << 31
            mach.cf = mach.zf = mach.sf = mach.of = mach.pf = True
            mach.step(mod.decode(mach.read_code, 0x1000))
            self.assertTrue(mach.cf and mach.zf and mach.sf and mach.of and mach.pf)
            self.assertEqual(mach.regs[1], 1)

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            # MOVMSKPD sibling still reads bits 63/127 only.
            mach, row, nxt = run(mod, "660f50ca",
                                 xmm={2: (1 << 127) | (1 << 95) | (1 << 31)})
            self.assertEqual((row.op, nxt, mach.regs[1]), ("movmskpd", 0x1004, 2))
            for bad in ("f30f50ca", "f20f50ca", "0f5008"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={2: 1 << 31})


if __name__ == "__main__":
    unittest.main()
