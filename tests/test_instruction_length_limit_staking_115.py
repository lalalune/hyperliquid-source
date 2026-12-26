#!/usr/bin/env python3
"""15-byte instruction-length limit in node #115 staking emulators.

staking_admission_gate115 and staking_listed_set115 decode redundant
prefixes and long immediate forms without any length check, so a
16-byte encoding such as fifteen 66 prefixes before a NOP decoded
and stepped as a 16-byte instruction (and still longer encodings
crashed with IndexError/struct.error from the 16-byte window).
Intel SDM: an instruction longer than 15 bytes raises #GP(0); it
never executes.  Exactly 15 bytes stays valid.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_admission_gate115 as gate_mod  # noqa: E402
import staking_listed_set115 as listed_mod  # noqa: E402

ENTRY = 0x1000
MODULES = (gate_mod, listed_mod)


def decode(mod, raw):
    code = bytes(raw) + b"\x90" * 32
    return mod.decode(lambda va, n: code[va - ENTRY:va - ENTRY + n], ENTRY)


class InstructionLengthLimitTest(unittest.TestCase):
    def test_exactly_15_bytes_still_decodes(self):
        for mod in MODULES:
            row = decode(mod, b"\x66" * 14 + b"\x90")  # 14 prefixes + nop
            self.assertEqual((row.op, row.size), ("nop", 15))
            row = decode(mod, b"\x66" * 5 + b"\x48\xb8" + bytes(8))
            self.assertEqual((row.op, row.size), ("mov", 15))

    def test_16_byte_encodings_are_refused(self):
        for mod in MODULES:
            for raw in (b"\x66" * 15 + b"\x90",          # prefixes + nop
                        b"\x66" * 14 + b"\x89\xd8",      # prefixes + mov
                        b"\x66" * 6 + b"\x48\xb8" + bytes(8)):  # + imm64
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, raw)

    def test_far_overlong_encodings_are_refused_cleanly(self):
        for mod in MODULES:
            for raw in (b"\x66" * 40 + b"\x90",
                        b"\x66" * 8 + b"\x48\xb8" + bytes(8)):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, raw)

    def test_ordinary_instructions_unaffected(self):
        for mod in MODULES:
            self.assertEqual(decode(mod, b"\x90").size, 1)
            row = decode(mod, b"\x48\x89\xd8")  # mov rax, rbx
            self.assertEqual((row.op, row.size), ("mov", 3))


if __name__ == "__main__":
    unittest.main()
