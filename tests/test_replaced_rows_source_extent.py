"""ReplacedRows.compare refuses a source extent that wraps the evidence file."""
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from replaced_rows import ReplacedRows


class SourceExtentTests(unittest.TestCase):
    def rows(self, evidence):
        rows = ReplacedRows.__new__(ReplacedRows)
        rows.root = ROOT
        rows.pins = {"evidence.bin": hashlib.sha256(evidence).hexdigest()}
        rows.files = {"evidence.bin": evidence}
        rows.docs = {}
        # A synthetic .text holding the target body at VA 0x1000.
        rows.node = bytes(0x100) + b"ABCD"
        rows.text = {"address": 0x1000, "offset": 0x100, "size": 4}
        return rows

    def row(self, offset, length):
        return {
            "id": "node115-example",
            "start": 0x1000,
            "end": 0x1004,
            "target_body_sha256": hashlib.sha256(b"ABCD").hexdigest(),
            "source": {
                "path": "evidence.bin",
                "encoding": "binary",
                "offset": offset,
                "length": length,
                "body_sha256": hashlib.sha256(b"ABCD").hexdigest(),
            },
        }

    def test_contained_extent_still_compares(self):
        rows = self.rows(b"xxABCDyy")
        self.assertTrue(rows.compare(self.row(2, 4))["raw_equal"])

    def test_wrapping_extent_is_refused(self):
        # offset -4 / length 12 over an 8-byte file slices
        # data[-4:8] == b"ABCD", so the tail body passed under an
        # extent that names no excerpt in the evidence.
        rows = self.rows(b"xxxxABCD")
        with self.assertRaises(AssertionError):
            rows.compare(self.row(-4, 12))

    def test_truncated_extent_is_refused(self):
        rows = self.rows(b"xxABC")
        with self.assertRaises(AssertionError):
            rows.compare(self.row(2, 4))


if __name__ == "__main__":
    unittest.main()
