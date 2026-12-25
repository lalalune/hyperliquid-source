"""Controls for the OutcomeSpec and PriorityRateDelayParams pretty-JSON windows (node 115 0x2bb1680, 0x2badf50; issue 11389)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-outcome-spec-pretty"


class OutcomeSpecPrettyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "windows.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, edit, blob=None):
        doc = copy.deepcopy(self.doc)
        edit(doc)
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob if blob is None else blob, quiet=True)

    def test_comparison(self):
        self.assertEqual(self.m["verify"](self.doc, self.blob, quiet=True), (2, 1128, 954))

    def test_tampering_is_rejected(self):
        self.rejects(lambda d: d["relocations"][0].pop(3))
        self.rejects(lambda d: d["windows"][0].update(component="foundation"))
        self.rejects(lambda d: d["windows"][0].update(end=d["windows"][0]["end"] + 1))
        flipped = bytearray(self.blob)
        flipped[0x20] ^= 1
        self.rejects(lambda d: None, bytes(flipped))

    def test_no_skip_predicates_in_source(self):
        src = (PACKET / "harness/l/src/exch.rs").read_text()
        for name in ("OutcomeSpec", "PriorityRateDelayParams"):
            line = next(x for x in src.splitlines() if "pub struct " + name + " " in x)
            self.assertNotIn("skip_serializing_if", line)
        body = (PACKET / "harness/l/src/body.rs").read_text()
        self.assertIn("#[serde(transparent)]\npub struct Duration(f64);", body)

    def test_registered_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/exchange-outcome-spec-pretty.json").read_bytes())
        self.assertEqual(len(shard["windows"]), len(self.doc["windows"]))
        for w, want in zip(shard["windows"], self.doc["windows"]):
            orig = w
            while isinstance(orig, dict) and orig != want and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual((w["id"], w["start"], w["end"], w["target_body_sha256"]),
                             (want["id"], want["start"], want["end"], want["target_body_sha256"]))
            self.assertEqual(orig, want)
        self.assertEqual([(w["start"], w["component"], w.get("dependency")) for w in shard["windows"]], [(0x2BADF50, "orderbook", None), (0x2BB1680, "exchange", None)])


if __name__ == "__main__":
    unittest.main()
