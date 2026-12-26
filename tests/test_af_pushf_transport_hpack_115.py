#!/usr/bin/env python3
"""Defined AF must survive add/sub -> pushf and popf -> pushf (#115).

transport_hpack_decode_115 and transport_hpack_encode_115 never
modelled AF: add_sub left it unset and pushf always emitted bit 4
as 0, so `mov al,0x0f; add al,1; pushf` (AF=1 architecturally)
produced an RFLAGS image with AF clear, and a popf/pushf round
trip dropped AF too. Worse, PF was already poisoned to None after
mul/imul/div, so a following pushf crashed with a raw TypeError
from int(None) instead of refusing to materialise an undefined
flag.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_hpack_decode_115 as decode_mod  # noqa: E402
import transport_hpack_encode_115 as encode_mod  # noqa: E402

ENTRY = 0x1000
RSP = 4
MODULES = (decode_mod, encode_mod)


def run(mod, raw, regs=None):
    code = bytes(raw) + b"\x90" * 16
    m = mod.Machine(object())
    m.regs[RSP] = mod.STACK_TOP - 0x100
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    pc = ENTRY
    while pc < ENTRY + len(raw):
        row = mod.decode(lambda va, n: code[va - ENTRY:va - ENTRY + n], pc)
        pc = m.step(row)
    return m


class AfPushfTests(unittest.TestCase):
    def test_add_nibble_carry_sets_af_in_pushf_image(self):
        for mod in MODULES:
            # mov al,0x0f; add al,1; pushf; pop rax
            m = run(mod, [0xB0, 0x0F, 0x04, 0x01, 0x9C, 0x58])
            self.assertTrue(m.af)
            self.assertEqual((m.regs[0] >> 4) & 1, 1)

    def test_sub_nibble_borrow_and_no_carry_control(self):
        for mod in MODULES:
            # mov al,0x10; sub al,1; pushf; pop rax  -> AF=1 (borrow)
            m = run(mod, [0xB0, 0x10, 0x2C, 0x01, 0x9C, 0x58])
            self.assertEqual((m.regs[0] >> 4) & 1, 1)
            # mov al,0x01; add al,1; pushf; pop rax  -> AF=0 control
            m = run(mod, [0xB0, 0x01, 0x04, 0x01, 0x9C, 0x58])
            self.assertFalse(m.af)
            self.assertEqual((m.regs[0] >> 4) & 1, 0)

    def test_popf_pushf_round_trips_af(self):
        for mod in MODULES:
            # push 0x10 (AF only, plus reserved bit via popf image);
            # popf; pushf; pop rax
            m = run(mod, [0x6A, 0x10, 0x9D, 0x9C, 0x58])
            self.assertTrue(m.af)
            self.assertEqual((m.regs[0] >> 4) & 1, 1)

    def test_pushf_refuses_undefined_pf_af_after_mul(self):
        for mod in MODULES:
            # mul bl; pushf -- PF/AF undefined: Halt, never TypeError,
            # and RSP must not have moved.
            with self.assertRaises(mod.Halt):
                run(mod, [0xF6, 0xE3, 0x9C], regs={0: 3, 3: 4})

    def test_pushf_refuses_undefined_af_after_logic(self):
        for mod in MODULES:
            # xor eax,eax; pushf -- AF undefined after logic ops
            with self.assertRaises(mod.Halt):
                run(mod, [0x31, 0xC0, 0x9C])


if __name__ == "__main__":
    unittest.main()
