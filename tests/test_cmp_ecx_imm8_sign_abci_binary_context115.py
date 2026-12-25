import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import abci_binary_context115 as target  # noqa: E402


class SelectorImm8Tests(unittest.TestCase):
    TABLE, CODE = 0x100, 0x200

    def select(self, imm, value):
        body = (b"\x0f\xb6\x0e" + b"\x83\xf9" + bytes([imm]) + b"\x75\x09"  # movzx ecx,[rsi]; cmp ecx,imm8; jne
                + b"\xb1\x01\x88\x48\x01\xc6\x00\x09\xc3"                  # equal: result 1
                + b"\xb1\x02\x88\x48\x01\xc6\x00\x09\xc3")                 # not equal: result 2
        mem = bytearray(0x300)
        mem[self.TABLE:self.TABLE + 4] = (self.CODE - self.TABLE).to_bytes(4, "little")
        mem[self.CODE:self.CODE + len(body)] = body
        saved = target.read_va
        target.read_va = lambda data, secs, va, size: (bytes(mem[va:va + size]), va)
        try:
            return target.selector(b"", [], self.CODE, self.CODE + len(body), self.TABLE, 1, 1, 99, value)
        finally:
            target.read_va = saved

    def test_high_immediate_never_equals_a_zero_extended_byte(self):
        for byte in (0x80, 0x90, 0xff):
            self.assertEqual(self.select(byte, bytes([byte])), 2, hex(byte))

    def test_low_immediates_still_match(self):
        self.assertEqual(self.select(0x41, b"A"), 1)
        self.assertEqual(self.select(0x7f, b"\x7f"), 1)
        self.assertEqual(self.select(0x41, b"B"), 2)


if __name__ == "__main__":
    unittest.main()
