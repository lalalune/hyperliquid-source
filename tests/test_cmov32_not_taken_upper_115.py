#!/usr/bin/env python3
"""CMOV r32 not-taken in five node #115 x86-64 interpreters.

A 32-bit CMOV occurs in the evm_keccak_ripemd_115 target body
(0x5cdad40: 0f 47 d1 cmova ecx,edx at 0x5cdb088 and 0x5cdb0de);
the other four tools share the same interpreter skeleton. A
conditional move whose condition is false leaves the destination
register completely untouched, upper half included; the
interpreters wrote the destination back at operand width either
way, so a not-taken 32-bit cmov zero-extended (cleared) the
upper 32 bits.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_keccak_ripemd_115 as evm  # noqa: E402
import fees_credit_caller_115 as fees  # noqa: E402
import funding_premium115 as premium  # noqa: E402
import funding_rate115 as rate  # noqa: E402
import gas_auction_price as gas  # noqa: E402

MODULES = (evm, fees, premium, rate, gas)
DEST = 0xAABBCCDD11223344
SRC = 0x55667788


def run(mod, code, zf):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = SRC
    machine.regs[mod.RCX] = DEST
    machine.zf = zf
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class Cmov32NotTakenUpper(unittest.TestCase):
    def test_not_taken_r32_preserves_upper(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)
            m = run(mod, bytes.fromhex("0f45c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)

    def test_taken_r32_zero_extends(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], SRC, mod.__name__)

    def test_r64_both_ways(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("480f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], SRC, mod.__name__)
            m = run(mod, bytes.fromhex("480f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)

    def test_r16_preserves_upper(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("660f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX],
                             (DEST & ~0xFFFF) | (SRC & 0xFFFF),
                             mod.__name__)
            m = run(mod, bytes.fromhex("660f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)


if __name__ == "__main__":
    unittest.main()
