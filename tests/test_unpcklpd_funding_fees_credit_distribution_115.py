#!/usr/bin/env python3
"""UNPCKLPD (66 0F 14) in node #115 evaluators.

Intel SDM: UNPCKLPD interleaves the low double-precision elements of
the destination and source: DEST[63:0] = DEST[63:0] (unchanged),
DEST[127:64] = SRC[63:0]. Both tools decoded the sibling UNPCKHPD
(66 0F 15) but refused 66 0f 14 ca (unpcklpd %xmm2,%xmm1) as
undecodable/unlisted. The F2/F3 forms stay refused.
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


FUNDING = load("funding_rate115")
FEES = load("fees_credit_distribution_115")
LO1, HI1 = 0x1111111111111111, 0xAAAAAAAAAAAAAAAA
LO2, HI2 = 0x2222222222222222, 0xBBBBBBBBBBBBBBBB


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run_funding(hexcode, xmm):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = FUNDING.Machine(FakeImage(code))
    for index, value in xmm.items():
        mach.xmm[index] = value
    row = FUNDING.decode(mach.read_code, 0x1000)
    return mach, row, mach.step(row)


def run_fees(hexcode, xmm):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    ins = FEES.decode_one(code, 0, 0x1000)
    mach = FEES.Machine(None, [ins])
    for index, value in xmm.items():
        mach.xmm[index] = [value & (1 << 64) - 1, value >> 64]
    mach.do_sse(ins)
    return mach, ins


class Unpcklpd(unittest.TestCase):
    def test_low_doublewords_interleave(self):
        mach, row, nxt = run_funding("660f14ca", {1: HI1 << 64 | LO1, 2: HI2 << 64 | LO2})
        self.assertEqual((row.op, nxt), ("unpcklpd", 0x1004))
        self.assertEqual(mach.xmm[1], LO2 << 64 | LO1)
        self.assertEqual(mach.xmm[2], HI2 << 64 | LO2)
        mach, ins = run_fees("660f14ca", {1: HI1 << 64 | LO1, 2: HI2 << 64 | LO2})
        self.assertEqual(ins.op, "unpcklpd")
        self.assertEqual(mach.xmm[1], [LO1, LO2])
        self.assertEqual(mach.xmm[2], [LO2, HI2])

    def test_extended_registers_and_self(self):
        # REX.R: unpcklpd %xmm2,%xmm9; REX.B: unpcklpd %xmm8,%xmm2.
        mach, _, nxt = run_funding("66440f14ca", {9: HI1 << 64 | LO1, 2: HI2 << 64 | LO2})
        self.assertEqual((nxt, mach.xmm[9]), (0x1005, LO2 << 64 | LO1))
        mach, _ = run_fees("66440f14ca", {9: HI1 << 64 | LO1, 2: HI2 << 64 | LO2})
        self.assertEqual(mach.xmm[9], [LO1, LO2])
        mach, _, _ = run_funding("66410f14d0", {2: HI1 << 64 | LO1, 8: HI2 << 64 | LO2})
        self.assertEqual(mach.xmm[2], LO2 << 64 | LO1)
        mach, _ = run_fees("66410f14d0", {2: HI1 << 64 | LO1, 8: HI2 << 64 | LO2})
        self.assertEqual(mach.xmm[2], [LO1, LO2])
        # Self form duplicates the low doubleword into both halves.
        mach, _, _ = run_funding("660f14c9", {1: HI1 << 64 | LO1})
        self.assertEqual(mach.xmm[1], LO1 << 64 | LO1)
        mach, _ = run_fees("660f14c9", {1: HI1 << 64 | LO1})
        self.assertEqual(mach.xmm[1], [LO1, LO1])

    def test_sibling_regression_and_refusals(self):
        mach, row, _ = run_funding("660f15ca", {1: HI1 << 64 | LO1, 2: HI2 << 64 | LO2})
        self.assertEqual((row.op, mach.xmm[1]), ("unpckhpd", HI2 << 64 | HI1))
        mach, ins = run_fees("660f15ca", {1: HI1 << 64 | LO1, 2: HI2 << 64 | LO2})
        self.assertEqual((ins.op, mach.xmm[1]), ("unpckhpd", [HI1, HI2]))
        for bad in ("f2660f14ca", "f3660f14ca"):
            with self.assertRaises(FUNDING.EvidenceError):
                run_funding(bad, {1: 0, 2: 0})
            with self.assertRaises(FEES.EvidenceError):
                run_fees(bad, {1: 0, 2: 0})


if __name__ == "__main__":
    unittest.main()
