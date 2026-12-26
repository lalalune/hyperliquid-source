"""Regression test refusing unprefixed high-byte source registers on movzx (#115).

Unprefixed 0F B6 with ModRM.rm 4..7 is `movzx r, ah/ch/dh/bh`.  The shared
interpreter decoded it as the low byte of rsp/rbp/rsi/rdi instead of refusing
it, while every per-tool copy and the shared movsx path (0F BE) already raise
`high byte register`.  With REX (0x40) the same encoding is spl/bpl/sil/dil
and must keep decoding.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402

MODULES = (x86_115,)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class MovzxHighByteTests(unittest.TestCase):
    def test_movzx_byte_source_rejects_high_byte_registers(self):
        for module in MODULES:
            for code in ([0x0F, 0xB6, 0xC4], [0x0F, 0xB6, 0xC5],
                         [0x0F, 0xB6, 0xC6], [0x0F, 0xB6, 0xC7]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_movzx_other_sources_still_decode(self):
        for module in MODULES:
            row = decode(module, [0x40, 0x0F, 0xB6, 0xC4])
            self.assertEqual((row.op, row.b, row.cc), ("movzx", ("r", 4), 1))
            row = decode(module, [0x0F, 0xB7, 0xC4])
            self.assertEqual((row.op, row.b, row.cc), ("movzx", ("r", 4), 2))
            row = decode(module, [0x0F, 0xB6, 0xC0])
            self.assertEqual((row.op, row.b, row.cc), ("movzx", ("r", 0), 1))
            row = decode(module, [0x0F, 0xB6, 0x03])
            self.assertEqual((row.op, row.a, row.cc), ("movzx", ("r", 0), 1))


if __name__ == "__main__":
    unittest.main()
