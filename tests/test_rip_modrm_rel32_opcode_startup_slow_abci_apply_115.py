"""Node #115: RIP-relative decoding must honour the encoding.

startup_check_flag.rip_target accepted any length leaving room
for the rel32, so the 7-byte lea read with length 8 reported
its target + 1. slow_abci_apply.lea_rip checked only REX.W + 8d,
so lea rcx, [rdx+0xb0] (ModRM mod=10, not RIP-relative) decoded
as a bogus RIP target. slow_abci_apply.rel32 accepted any
opcode byte, so a rel8 je or a two-byte jcc rel32 decoded with
the wrong instruction end, and a float opcode alias-matched e8.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
import slow_abci_apply_115 as slow
import startup_check_flag_115 as startup


class RipDecodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(startup.TARGET, manifest_item(ROOT, startup.RELATIVE))
        cls.data = startup.TARGET.read_bytes()

    def test_exact_rip_target_lengths_decode_real_targets(self):
        self.assertEqual(
            startup.rip_target(self.data, 0x150121E, b'\x48\x8d\x05', 7),
            startup.LAZY_CELL)
        self.assertEqual(
            startup.rip_target(self.data, 0x2AE4627, b'\xe8', 5),
            0x2AEAEF0)
        for va, prefix, length, target in startup.REFERENCES:
            self.assertEqual(
                startup.rip_target(self.data, va, prefix, length), target)

    def test_inexact_rip_target_length_refused_not_shifted(self):
        for length in (8, 9, 15, 6, 3, 0, -1, True, 7.0):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    startup.rip_target(
                        self.data, 0x150121E, b'\x48\x8d\x05', length)
        with self.assertRaises(ValueError):
            startup.rip_target(self.data, 0x2AE4627, b'\xe8', 6)
        with self.assertRaises(ValueError):
            startup.rip_target(
                self.data, 0x150121E, bytearray(b'\x48\x8d\x05'), 7)

    def test_lea_rip_requires_rip_relative_modrm(self):
        for va, target in slow.LEAS:
            self.assertEqual(slow.lea_rip(self.data, va), target)
        # lea rcx, [rdx+0xb0] (48 8d 8a ..) and
        # lea rdx, [rsp+0x100] (48 8d 94 24 ..): ModRM mod != 00
        # or r/m != 101, so neither is RIP-relative.
        for va in (0x5A346D9, 0x5A34E39):
            with self.subTest(va=hex(va)):
                with self.assertRaises(ValueError):
                    slow.lea_rip(self.data, va)

    def test_rel32_requires_call_or_jmp_opcode(self):
        for va, target in slow.CALLS:
            self.assertEqual(slow.rel32(self.data, va, 0xE8), target)
        for va, target in slow.JUMPS:
            self.assertEqual(slow.rel32(self.data, va, 0xE9), target)
        # je rel8 (74 7a) ends at va+2; jne rel32 (0f 85 ..) is a
        # two-byte opcode ending at va+6; 232.0 alias-matches e8.
        for va, opcode in ((0x59EDC6E, 0x74), (0x59EDC7E, 0x0F),
                           (slow.CALLS[0][0], 232.0),
                           (slow.CALLS[0][0], True)):
            with self.subTest(va=hex(va), opcode=opcode):
                with self.assertRaises(ValueError):
                    slow.rel32(self.data, va, opcode)


if __name__ == '__main__':
    unittest.main()
