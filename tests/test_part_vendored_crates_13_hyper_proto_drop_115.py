"""Controls for the hyper client connection drop comparison of part vendored-crates-13 (issue 11389)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-13-hyper-proto-drop"


class HyperProtoDropTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"]), (2, 853, 699))
        got = {r["start"]: (r["end"] - r["start"], r["crate"], r["codegen_units"], len(r["relocations"])) for r in self.doc["records"]}
        self.assertEqual(got, {0x15BC820: (792, "futures_util", 16, 40), 0x2E6DEF0: (61, "core", 16, 4)})
        syms = {r["start"]: r["symbol"] for r in self.doc["records"]}
        self.assertIn("into_future..IntoFuture$LT$hyper..client..conn..Connection", syms[0x15BC820])
        self.assertIn("FnOnce9call_once", syms[0x2E6DEF0])
        self.assertEqual(self.cfg["only"], [0x15BC820, 0x2E6DEF0])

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
        self.assertIsNone(owner("_ZN6p13app4main17h0E", self.cfg))
        self.assertEqual(owner("_ZN102_$LT$futures_util..future..future..map..Map$LT$Fut$C$F$GT$$u20$as$u20$core..future..future..Future$GT$4poll17h0E", self.cfg), "futures_util")


if __name__ == "__main__":
    unittest.main()
