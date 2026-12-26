#!/usr/bin/env python3
"""ADDSUBPD/ADDSUBPS (66/F2 0F D0) in two #115 interpreters.

ADDSUBPD subtracts the low double-precision lane and adds the high
one; ADDSUBPS alternates subtract/add across the four single lanes
(Intel SDM). fees_credit_caller_115 and evm_keccak_ripemd_115 had no
0F D0 decode branch at all, so both valid encodings fell through to
"undecodable opcode 0xf" even though the sibling packed add/sub forms
(66 0F 58/5C, F2 scalar forms) are modelled.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_keccak_ripemd_115 as keccak  # noqa: E402
import fees_credit_caller_115 as fees  # noqa: E402

MODULES = (fees, keccak)


def d64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def run(mod, code, xmm0, xmm1):
    row = mod.decode(lambda va, n: (bytes(code) + b"\x90" * 16)[:n], 0x1000)
    machine = mod.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.step(row)
    return row, machine.xmm[0]


class AddsubTests(unittest.TestCase):
    def test_addsubpd_subtracts_low_adds_high(self):
        for mod in MODULES:
            # addsubpd xmm0, xmm1: [10.0, 10.0] -/+ [1.0, 1.0]
            row, result = run(mod, [0x66, 0x0F, 0xD0, 0xC1],
                              d64(10.0) | d64(10.0) << 64,
                              d64(1.0) | d64(1.0) << 64)
            self.assertEqual(row.op, "addsubpd")
            self.assertEqual(result, d64(9.0) | d64(11.0) << 64)

    def test_addsubps_alternates_sub_add(self):
        for mod in MODULES:
            # addsubps xmm0, xmm1: lanes 10 -/+ 1 -> 9, 11, 9, 11
            row, result = run(mod, [0xF2, 0x0F, 0xD0, 0xC1],
                              sum(f32(10.0) << (32 * i) for i in range(4)),
                              sum(f32(1.0) << (32 * i) for i in range(4)))
            self.assertEqual(row.op, "addsubps")
            self.assertEqual(
                result,
                sum(f32(v) << (32 * i)
                    for i, v in enumerate((9.0, 11.0, 9.0, 11.0))))

    def test_no_prefix_and_f3_still_refused(self):
        for mod in MODULES:
            for code in ([0x0F, 0xD0, 0xC1], [0xF3, 0x0F, 0xD0, 0xC1]):
                with self.assertRaises(mod.EvidenceError):
                    mod.decode(
                        lambda va, n, c=code: (bytes(c) + b"\x90" * 16)[:n],
                        0x1000)


if __name__ == "__main__":
    unittest.main()
