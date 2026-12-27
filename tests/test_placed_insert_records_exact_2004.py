import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-internal-placed-insert"
sys.path[:0] = [str(ROOT / "tools"), str(PACKET)]
spec = importlib.util.spec_from_file_location("placed_insert_2004", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RecordsExact(unittest.TestCase):
    def test_negative_offset_refused(self):
        blob = b"abcd"
        row = {"offset": -4, "length": 4,
               "sha256": hashlib.sha256(blob).hexdigest()}
        with self.assertRaisesRegex(ValueError, "object extent"):
            v.piece(blob, row)

    def test_extra_record_refused(self):
        records = {k: {"offset": 0, "length": 0} for k in
                   ("private", "private_drop", "public", "public_drop", "extra")}
        with self.assertRaisesRegex(ValueError, "record set"):
            v.check(None, b"", records, b"", [])


if __name__ == "__main__":
    unittest.main()
