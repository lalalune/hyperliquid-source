#!/usr/bin/env python3
"""CMOV r32 not-taken in the order-band / TWAP-advance interpreters (#115).

A 32-bit CMOV occurs in the named bodies of both tools
(order_band_gates_115 perp gate body 0x4488300: 44 0f 4e c0
cmovle r8d,eax at 0x4488b78; twap_advance_115 advance body
0x5a145d0: 0f 44 f2 cmove esi,edx at 0x5a14869). A conditional
move whose condition is false leaves the destination register
completely untouched, upper half included; both interpreters
wrote the destination back at operand width either way, so a
not-taken 32-bit cmov zero-extended (cleared) the upper 32 bits.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import order_band_gates_115 as order_band  # noqa: E402
import twap_advance_115 as twap_advance  # noqa: E402

MODULES = (order_band, twap_advance)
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
            # cmove ecx,eax with ZF=0: not taken, rcx untouched.
            m = run(mod, bytes.fromhex("0f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)
            # cmovne ecx,eax with ZF=1: not taken, rcx untouched.
            m = run(mod, bytes.fromhex("0f45c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)

    def test_taken_r32_zero_extends_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], SRC, mod.__name__)

    def test_taken_and_not_taken_r64_both(self):
        for mod in MODULES:
            # cmove rcx,rax taken copies the full 64 bits.
            m = run(mod, bytes.fromhex("480f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX], SRC, mod.__name__)
            m = run(mod, bytes.fromhex("480f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)

    def test_r16_preserves_upper_both(self):
        for mod in MODULES:
            # 66 0f 44 c8 cmove cx,ax: taken writes only cx.
            m = run(mod, bytes.fromhex("660f44c8"), zf=True)
            self.assertEqual(m.regs[mod.RCX],
                             (DEST & ~0xFFFF) | (SRC & 0xFFFF),
                             mod.__name__)
            m = run(mod, bytes.fromhex("660f44c8"), zf=False)
            self.assertEqual(m.regs[mod.RCX], DEST, mod.__name__)


if __name__ == "__main__":
    unittest.main()
