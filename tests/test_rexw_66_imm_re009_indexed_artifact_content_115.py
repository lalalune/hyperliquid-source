import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re009_indexed_artifact_content_115 as target  # noqa: E402


class RexwOverridesOpsizeTests(unittest.TestCase):
    def decode(self, code):
        class FakeImage(target.Image):
            def __init__(self):
                self.cache = {}

            def read(self, va, n):
                return (code + b"\x90" * 16)[va - 0x1000:va - 0x1000 + n]
        return target.decode(FakeImage(), 0x1000)

    def test_rexw_forms_read_imm32(self):
        for text in ("664881c178563412", "66483d78563412", "6648c7c078563412"):
            ins = self.decode(bytes.fromhex(text))
            self.assertEqual((ins.length, ins.size, ins.imm), (len(text) // 2, 8, 0x12345678), text)

    def test_66_without_rexw_still_reads_imm16(self):
        for text in ("6681c13412", "663d3412", "66c7c03412"):
            ins = self.decode(bytes.fromhex(text))
            self.assertEqual((ins.length, ins.size, ins.imm), (len(text) // 2, 2, 0x1234), text)


if __name__ == "__main__":
    unittest.main()
