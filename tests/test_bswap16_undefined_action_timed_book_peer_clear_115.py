import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115  # noqa: E402
import book_peer_clear_115  # noqa: E402

TOOLS = (action_timed_router_115, book_peer_clear_115)


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), 0x1000)


class Bswap16UndefinedTests(unittest.TestCase):
    def test_bswap_r16_refused(self):
        # 66 0F C8+r: operand size 16, result undefined (Intel SDM).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for reg in range(8):
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, bytes([0x66, 0x0F, 0xC8 + reg]))

    def test_bswap_r32_decodes_and_zero_extends(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = decode(tool, b"\x0f\xc8")  # bswap eax
                self.assertEqual((row.op, row.width), ("bswap", 4))
                m = tool.Machine(None)
                m.regs[tool.RAX] = 0xDEADBEEF11223344
                m.step(row)
                self.assertEqual(m.regs[tool.RAX], 0x44332211)

    def test_bswap_r64_decodes_and_swaps_full(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 66 + REX.W: REX.W wins, operand size stays 64.
                for code in (b"\x48\x0f\xc8", b"\x66\x48\x0f\xc8"):
                    row = decode(tool, code)
                    self.assertEqual((row.op, row.width), ("bswap", 8))
                    m = tool.Machine(None)
                    m.regs[tool.RAX] = 0x0123456789ABCDEF
                    m.step(row)
                    self.assertEqual(m.regs[tool.RAX], 0xEFCDAB8967452301)


if __name__ == "__main__":
    unittest.main()
