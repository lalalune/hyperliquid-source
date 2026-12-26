#!/usr/bin/env python3
"""Unprefixed 0F6F/0F7F is the MMX MOVQ move, not a 128-bit XMM move (#115).

twap_slice_115 and vault_withdraw_gate_115 decoded every 0F6F/0F7F as
the 16-byte "movx" form regardless of prefix, so the MMX encoding
`0f 6f c1` (movq mm0, mm1) copied a full 128-bit XMM register and
`f2 0f 6f c1`, which is not a valid mandatory-prefix form at all, did
the same.  Only 66 0F6F/0F7F (MOVDQA) and F3 0F6F/0F7F (MOVDQU) are
the 128-bit XMM moves this subset models; the MMX and F2 forms now
refuse to decode instead of executing at the wrong width.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_slice_115 as slice_mod  # noqa: E402
import vault_withdraw_gate_115 as vault_mod  # noqa: E402

ENTRY = 0x1000
MODULES = (slice_mod, vault_mod)


def decode(mod, raw):
    code = bytes(raw) + b"\x90" * 16
    return mod.decode(lambda va, n: code[va - ENTRY:va - ENTRY + n], ENTRY)


class MmxMovqFormTest(unittest.TestCase):
    def test_unprefixed_0f6f_0f7f_refused(self):
        for mod in MODULES:
            for raw in ([0x0F, 0x6F, 0xC1], [0x0F, 0x7F, 0xC1],
                        [0x0F, 0x6F, 0x00], [0x0F, 0x7F, 0x00]):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, raw)

    def test_f2_0f6f_0f7f_refused(self):
        for mod in MODULES:
            for raw in ([0xF2, 0x0F, 0x6F, 0xC1], [0xF2, 0x0F, 0x7F, 0xC1]):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, raw)

    def test_movdqa_movdqu_still_decode_as_movx(self):
        for mod in MODULES:
            for prefix in (0x66, 0xF3):
                row = decode(mod, [prefix, 0x0F, 0x6F, 0xC1])
                self.assertEqual((row.op, row.a, row.b, row.width),
                                 ("movx", ("x", 0), ("x", 1), 16))
                row = decode(mod, [prefix, 0x0F, 0x7F, 0xC1])
                self.assertEqual((row.op, row.a, row.b, row.width),
                                 ("movx", ("x", 1), ("x", 0), 16))

    def test_movdqa_step_copies_full_xmm(self):
        for mod in MODULES:
            machine = mod.Machine(object())
            machine.xmm[1] = (1 << 128) - 1
            machine.xmm[0] = 0
            machine.step(decode(mod, [0x66, 0x0F, 0x6F, 0xC1]))
            self.assertEqual(machine.xmm[0], (1 << 128) - 1)


if __name__ == "__main__":
    unittest.main()
