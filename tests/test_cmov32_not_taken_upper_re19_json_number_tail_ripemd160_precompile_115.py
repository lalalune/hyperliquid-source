#!/usr/bin/env python3
"""CMOV r32 not-taken in the RE-019 JSON tail / RIPEMD-160 interpreters (#115).

A 32-bit CMOV occurs in the named bodies of both tools
(re19_json_number_tail_115 tail body 0x3ef20f0: 0f 48 c8
cmovs ecx,eax at 0x3ef22c0; ripemd160_precompile_115 block body
0x5c3ce60: 0f 42 fe cmovb edi,esi at 0x5c3eb11). A conditional
move whose condition is false leaves the destination register
completely untouched, upper half included; both interpreters
wrote the destination back at operand width either way, so a
not-taken 32-bit cmov zero-extended (cleared) the upper 32 bits.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re19_json_number_tail_115 as re19  # noqa: E402
import ripemd160_precompile_115 as ripemd  # noqa: E402

MODULES = (re19, ripemd)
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
    def test_not_taken_r32_preserves_upper_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)
            m = run(mod, bytes.fromhex("0f45c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)

    def test_taken_r32_zero_extends_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], SRC, mod.__name__)

    def test_taken_and_not_taken_r64_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("480f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], SRC, mod.__name__)
            m = run(mod, bytes.fromhex("480f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)

    def test_r16_preserves_upper_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("660f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX],
                             (DEST & ~0xFFFF) | (SRC & 0xFFFF),
                             mod.__name__)
            m = run(mod, bytes.fromhex("660f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)


if __name__ == "__main__":
    unittest.main()
