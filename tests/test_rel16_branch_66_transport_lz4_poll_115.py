#!/usr/bin/env python3
"""66-prefixed E8/E9/0F8x is the rel16 branch form, not rel32 (#115).

transport_lz4_stream_api_115 and transport_poll_shells_115 read a
4-byte displacement for every near call/jump/Jcc, so `66 e9 05 00`
(jmpw +5, a 4-byte instruction) swallowed the two following bytes
and computed a wild target, and `66 0f 85 05 00` (jne rel16) did
the same.  The rel16 form truncates RIP to 16 bits and is outside
the subset both interpreters model, so it now refuses to decode
instead of executing to the wrong address.  Plain rel32 forms and
the REX.W-overrides-66 form still decode as rel32.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_stream_api_115 as lz4_mod  # noqa: E402
import transport_poll_shells_115 as poll_mod  # noqa: E402

ENTRY = 0x1000


class _Img:
    def __init__(self, code):
        self.code = code
        self.patches = {}
        self.cache = {}

    def byte(self, va):
        return self.code[va - ENTRY]

    def window(self, va, n=16):
        return self.code[va - ENTRY:va - ENTRY + n]


def decode_lz4(raw):
    return lz4_mod.decode(_Img(bytes(raw) + b"\x90" * 16), ENTRY)


def decode_poll(raw):
    return poll_mod.decode(bytes(raw) + b"\x90" * 16, ENTRY)


REL16 = (
    [0x66, 0xE9, 0x05, 0x00],        # jmpw +5
    [0x66, 0xE8, 0x05, 0x00],        # callw +5
    [0x66, 0x0F, 0x85, 0x05, 0x00],  # jne rel16
    [0x66, 0x0F, 0x84, 0xFB, 0xFF],  # je rel16 -5
)


class Rel16BranchTest(unittest.TestCase):
    def test_rel16_forms_refused_lz4(self):
        for raw in REL16:
            with self.assertRaises(lz4_mod.Fault):
                decode_lz4(raw)

    def test_rel16_forms_refused_poll(self):
        for raw in REL16:
            with self.assertRaises(ValueError):
                decode_poll(raw)

    def test_plain_rel32_still_decodes(self):
        row = decode_lz4([0xE9, 0x05, 0x00, 0x00, 0x00])
        self.assertEqual((row.op, row.size, row.imm), ("jmp", 5, ENTRY + 10))
        row = decode_lz4([0x0F, 0x85, 0x05, 0x00, 0x00, 0x00])
        self.assertEqual((row.op, row.size, row.imm), ("jcc", 6, ENTRY + 11))
        row = decode_poll([0xE8, 0x05, 0x00, 0x00, 0x00])
        self.assertEqual((row.op, row.length, row.a),
                         ("call", 5, ("i", ENTRY + 10)))
        row = decode_poll([0x0F, 0x85, 0x05, 0x00, 0x00, 0x00])
        self.assertEqual((row.op, row.length, row.a),
                         ("jne", 6, ("i", ENTRY + 11)))

    def test_rex_w_overrides_66_to_rel32(self):
        row = decode_lz4([0x66, 0x48, 0xE9, 0x05, 0x00, 0x00, 0x00])
        self.assertEqual((row.op, row.size, row.imm), ("jmp", 7, ENTRY + 12))
        row = decode_poll([0x66, 0x48, 0xE9, 0x05, 0x00, 0x00, 0x00])
        self.assertEqual((row.op, row.length, row.a),
                         ("jmp", 7, ("i", ENTRY + 12)))


if __name__ == "__main__":
    unittest.main()
