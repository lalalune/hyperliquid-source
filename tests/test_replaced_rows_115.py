"""Negative controls for tests/replaced_rows.py on rows that pull request 18243 replaced."""
import copy
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from byte_progress import load_registry
from replaced_rows import ReplacedRows


class ReplacedRowControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        registry = load_registry(ROOT)
        cls.rows = ReplacedRows(ROOT, registry)
        cls.live = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}

    def rejected(self, row, oldest):
        with self.assertRaises((AssertionError, ValueError)):
            self.rows.pinned(row, oldest.__eq__)

    def changed_body(self, row, at):
        s, size = row["source"], row["end"] - row["start"]
        body = bytearray(self.rows.evidence(s["path"])[s["offset"]:s["offset"] + size])
        body[at] ^= 1
        name = f"changed-{row['start']:x}-{at}"
        self.rows.files[name] = bytes(body)
        return dict(row, source=dict(path=name, encoding="binary", offset=0, length=size,
                                     body_sha256=hashlib.sha256(body).hexdigest()))

    def test_replaced_rows(self):
        # Two linked bodies (the first over a nested chain), one placed body and one with a relocation mask.
        for start, depth in ((0x144CAA0, 3), (0x5BD5080, 2), (0x15C2DB0, 3), (0x1F9AD20, 2)):
            with self.subTest(start=hex(start)):
                row = self.live[start]
                chain = list(self.rows.chain(row))
                self.assertGreaterEqual(len(chain), depth)
                oldest = chain[-1]
                self.assertEqual(self.rows.pinned(row, oldest.__eq__), oldest)
                ref = row.get("relocations")
                fields = self.rows.record(ref) if ref else []
                masked = {f["offset"] + i for f in fields for i in range(4)}
                free = [i for i in range(row["end"] - row["start"]) if i not in masked]
                for at in (free[0], free[len(free) // 2], free[-1]):
                    self.rejected(self.changed_body(row, at), oldest)
                for key, value in (("end", row["end"] - 1), ("start", row["start"] + 1), ("component", "exchange"),
                                   ("dependency", "zstandard"), ("target_body_sha256", "0" * 64)):
                    self.rejected(dict(row, **{key: value}), oldest)
                    # The same change in both rows is caught by the target bytes, or by the pinned row itself.
                    both = copy.deepcopy(row)
                    both[key] = both["prior_candidate"][key] = value
                    self.rejected(both, oldest)
                self.rejected({k: v for k, v in row.items() if k != "prior_candidate"}, oldest)
                source = dict(row["source"], length=row["source"]["length"] - 1)
                self.rejected(dict(row, source=source), oldest)

    def test_mask_is_needed(self):
        # The newest body of this function has every operand in place; an older one still needs its mask.
        row = next(row for row in self.rows.chain(self.live[0x1F9AD20]) if row.get("relocations"))
        self.assertFalse(self.rows.compare(row)["raw_equal"])
        with self.assertRaisesRegex(AssertionError, "body differs"):
            self.rows.compare(dict(row, relocations=None))


if __name__ == "__main__":
    unittest.main()
