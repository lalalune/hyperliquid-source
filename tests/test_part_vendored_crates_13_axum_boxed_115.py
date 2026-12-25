"""Controls for the evm-rpc Response<String> helper comparison of part vendored-crates-13 (issue 11389)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-13-axum-boxed"


class AxumBoxedTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"]), (1, 245, 210))
        got = {r["start"]: (r["end"] - r["start"], r["crate"], r["codegen_units"], len(r["relocations"])) for r in self.doc["records"]}
        self.assertEqual(got, {0x2A5EC30: (245, "evm_rpc", 16, 9)})
        syms = {r["start"]: r["symbol"] for r in self.doc["records"]}
        self.assertTrue(syms[0x2A5EC30].startswith("_ZN4p13n3bxd9via_parts17h"))
        self.assertEqual(self.cfg["only"], [0x2A5EC30])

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
        self.assertIsNone(owner("_ZN4p13n6client4post28_$u7b$$u7b$closure$u7d$$u7d$17h0E", self.cfg))
        self.assertIsNone(owner("_ZN4p13n3bxd12boxed_string17h0E", self.cfg))
        self.assertEqual(owner("_ZN4p13n3bxd9via_parts17h0E", self.cfg), "evm_rpc")

    def test_window_attribution(self):
        rows = self.m["windows"](self.doc, self.cfg, "x")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["component"], "evm-rpc")
        self.assertNotIn("dependency", rows[0])


if __name__ == "__main__":
    unittest.main()
