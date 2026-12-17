"""Controls for the rayon job comparisons of part vendored-crates-13 (issue 3929)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-13-rayon"


class RayonJobTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.cfg = json.loads((PACKET / "packet.json").read_text())
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob if blob is None else blob, self.cfg)

    def test_records(self):
        totals = self.m["verify"](self.doc, self.blob, self.cfg)
        self.assertEqual((totals["fdes"], totals["bytes"]), (73, 56338))
        rows = {r["start"]: r for r in self.doc["records"]}
        for start, size, copies in ((0x56693E0, 761, 8), (0x2A11980, 520, 5)):
            same = [r for r in rows.values() if r["source_offset"] == rows[start]["source_offset"]]
            self.assertEqual((rows[start]["end"] - start, len(same)), (size, copies))
            self.assertIn("StackJob", rows[start]["symbol"])

    def test_changed_literal_byte(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        blob = bytearray(self.blob)
        blob[row["source_offset"] + next(i for i in range(99) if i not in masked)] ^= 1
        doc = copy.deepcopy(self.doc)
        doc["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        for r in doc["records"]:
            a = r["source_offset"]
            r["source_body_sha256"] = hashlib.sha256(blob[a:a + r["end"] - r["start"]]).hexdigest()
        self.rejects(doc, bytes(blob))

    def test_changed_extent_mask_or_count(self):
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1),
                     lambda r: r.update(locations=["l1/src/exchange.rs:42"])):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            self.rejects(doc)

    def test_harness_symbols_earn_nothing(self):
        owner = self.m["owner"]
        self.assertIsNone(owner("_ZN4core3ptr9drop_in_place$LT$rayon..iter..X$LT$p13r..jobs..Big$GT$$GT$17h0E", self.cfg))
        self.assertIsNone(owner("_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h0E", self.cfg))
        self.assertEqual(owner("_ZN10rayon_core8registry9in_worker17h0E", self.cfg), "rayon_core")


if __name__ == "__main__":
    unittest.main()
