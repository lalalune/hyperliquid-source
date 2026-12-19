"""Controls for the alloc::boxed::box_new_uninit comparisons of part vendored-crates-13 (issue 11389)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-13-box-new-uninit"


class BoxNewUninitTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"]), (3, 132))
        starts = sorted(r["start"] for r in self.doc["records"])
        self.assertEqual(starts, [0x2B7B820, 0x37BE1F0, 0x543BF40])
        for r in self.doc["records"]:
            self.assertEqual((r["end"] - r["start"], r["source_offset"], r["crate"]), (44, 0, "alloc"))
            self.assertTrue(r["symbol"].endswith("5alloc5boxed14box_new_uninit"))
            self.assertEqual([f["offset"] for f in r["relocations"]], [15, 40])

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
        self.assertIsNone(owner("_RNvNtCs0_4p13b11one_address", self.cfg))
        self.assertIsNone(owner("_RNvCsfLfy6EI15iL_7___rustc12___rust_alloc", self.cfg))
        self.assertIsNone(owner("_RINvNtCs0_5alloc5boxed3newpE", self.cfg))
        self.assertEqual(owner("_RNvNtCslNYArtu3iFV_5alloc5boxed14box_new_uninit", self.cfg), "alloc")


if __name__ == "__main__":
    unittest.main()
