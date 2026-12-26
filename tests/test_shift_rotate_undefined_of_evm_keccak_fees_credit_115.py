#!/usr/bin/env python3
"""Undefined OF after multi-bit shifts/rotates in two #115 emulators.

SHL/SHR/SAR, ROL/ROR and SHLD/SHRD define OF only for a count of 1
(Intel SDM); a masked count above 1 leaves OF undefined and a count
of 0 leaves every flag unchanged. evm_keccak_ripemd_115 and
fees_credit_caller_115 kept a concrete OF instead -- stale from an
earlier instruction for rotates and double shifts, forced clear by
set_logic for shifts -- so a following jo/jl read a value the
hardware never promised.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_keccak_ripemd_115 as keccak  # noqa: E402
import fees_credit_caller_115 as fees  # noqa: E402

TOOLS = (keccak, fees)


def run(tool, code, regs=None, of=True):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    machine = tool.Machine(None)
    machine.regs[0] = 0x40000000
    machine.regs[3] = 0x80000000
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.of = of
    machine.step(tool.decode(lambda va, n: blob[:n], 0))
    return machine


class UndefinedOverflowFlagTests(unittest.TestCase):
    def test_count_above_one_poisons_of(self):
        cases = (
            "c1e002",    # shl eax, 2
            "c1e802",    # shr eax, 2
            "c1f802",    # sar eax, 2
            "c1c002",    # rol eax, 2
            "c1c802",    # ror eax, 2
            "0fa4d802",  # shld eax, ebx, 2
            "0facd802",  # shrd eax, ebx, 2
        )
        for tool in TOOLS:
            for code in cases:
                with self.subTest(tool=tool.__name__, code=code):
                    machine = run(tool, code)
                    self.assertIsNone(machine.of)
                    with self.assertRaises(tool.Halt):
                        machine.condition(0)   # jo must not read stale OF
                    with self.assertRaises(tool.Halt):
                        machine.condition(12)  # jl neither

    def test_defined_flags_still_readable_after_multi_bit_shift(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "c1e002")  # shl eax, 2: CF/ZF defined
                self.assertTrue(machine.cf)
                self.assertTrue(machine.condition(2))   # jb
                self.assertTrue(machine.condition(4))   # je

    def test_count_one_and_zero_keep_defined_of(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # shl eax, 1 with eax=0x40000000: OF = MSB(result) ^ CF
                machine = run(tool, "c1e001")
                self.assertTrue(machine.of)
                self.assertTrue(machine.condition(0))
                # A masked count of 0 leaves OF untouched.
                for code in ("c1e000", "c1c000", "0fa4d800", "0facd800"):
                    machine = run(tool, code)
                    self.assertTrue(machine.of, code)
                    self.assertTrue(machine.condition(0), code)

    def test_flag_op_after_multi_bit_shift_restores_of(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "c1e002")  # shl eax, 2
                blob = bytes.fromhex("85c0").ljust(16, b"\x90")  # test eax, eax
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertFalse(machine.of)
                self.assertFalse(machine.condition(0))


if __name__ == "__main__":
    unittest.main()
