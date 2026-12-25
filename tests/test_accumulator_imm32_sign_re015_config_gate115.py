import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re015_config_gate115 as target  # noqa: E402


class AccumulatorImmediateTests(unittest.TestCase):
    def row(self, text):
        rows = target.decode(bytes.fromhex(text), 0x1000)
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_rexw_accumulator_matches_the_modrm_encoding(self):
        for acc, modrm in (("05", "81c0"), ("0d", "81c8"), ("25", "81e0"), ("2d", "81e8"), ("35", "81f0"),
                           ("3d", "81f8"), ("a9", "f7c0")):
            for imm in ("00000080", "f0ffffff", "78563412"):
                want = int.from_bytes(bytes.fromhex(imm), "little", signed=True)
                self.assertEqual(self.row("48" + modrm + imm)["immediate"], want)
                self.assertEqual(self.row("48" + acc + imm)["immediate"], want, acc + imm)

    def test_narrower_forms_are_unchanged(self):
        for text, want in (("3d00000080", 0x80000000), ("a900000080", 0x80000000), ("663d0080", 0x8000), ("3c80", 0x80)):
            self.assertEqual(self.row(text)["immediate"], want, text)


if __name__ == "__main__":
    unittest.main()
