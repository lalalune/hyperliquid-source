"""Check the shared #115 decoder on mod=00 r/m=101 with REX.B: [r13 + disp32], not RIP-relative."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x86


def decode_bytes(data, va=0x1000):
    window = bytes(data) + b"\x90" * 16
    return x86.decode(lambda at, n: window[at - va:at - va + n], va)


class RexbBase115(unittest.TestCase):
    def test_rexb_rm101_mod00_reads_r13_disp32(self):
        insn = decode_bytes(bytes([0x41, 0x8B, 0x05, 0x78, 0x56, 0x34, 0x12]))
        self.assertEqual((insn.op, insn.size), ("mov", 7))
        self.assertEqual(insn.a, ("r", 0))
        self.assertEqual(insn.b, ("m", 13, None, 1, 0x12345678, False))
        self.assertIsNone(insn.rip_at)

    def test_without_rexb_rm101_mod00_stays_rip_relative(self):
        insn = decode_bytes(bytes([0x8B, 0x05, 0x78, 0x56, 0x34, 0x12]))
        self.assertEqual((insn.op, insn.size), ("mov", 6))
        self.assertEqual(insn.b, ("m", None, None, 1, 0x1234667E, False))
        self.assertEqual(insn.rip_at, 2)

    def test_rexb_sib_base101_mod00_reads_r13_disp32(self):
        insn = decode_bytes(bytes([0x41, 0x8B, 0x04, 0x75, 0x78, 0x56, 0x34, 0x12]))
        self.assertEqual((insn.op, insn.size), ("mov", 8))
        self.assertEqual(insn.b, ("m", 13, 6, 2, 0x12345678, False))

    def test_without_rexb_sib_base101_mod00_keeps_index_and_no_base(self):
        insn = decode_bytes(bytes([0x42, 0x8B, 0x04, 0x75, 0x78, 0x56, 0x34, 0x12]))
        self.assertEqual((insn.op, insn.size), ("mov", 8))
        self.assertEqual(insn.b, ("m", None, 14, 2, 0x12345678, False))


if __name__ == "__main__":
    unittest.main()
