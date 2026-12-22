"""Controls for the partial Pc rmp serializer comparison (node #115 0x2bbb0b0, 0x2bbb250; issue #11389)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-pc-serialize"


class PcSerializeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, edit):
        doc = copy.deepcopy(self.doc)
        edit(doc)
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob)

    def test_partial_comparison(self):
        rows = self.m["verify"](self.doc, self.blob)
        self.assertEqual(rows, [("0x2bbb0b0", 403, 351, 8), ("0x2bbb250", 680, 628, 8),
                                ("0x537ebf0", 403, 359, 8), ("0x537e940", 680, 639, 8),
                                ("0x3694d30", 403, 359, 8), ("0x3695200", 680, 639, 8)])
        prim = {r["start"]: r for r in self.doc["records"]}
        for c in self.doc["copies"]:
            p = prim[c["primary"]]
            self.assertEqual(c["non_relocation_difference_offsets"], p["non_relocation_difference_offsets"])
            self.assertEqual(c["source_body_sha256"], p["source_body_sha256"])
        for r in self.doc["records"]:
            self.assertFalse(r["relocation_qualified"])
            self.assertEqual(r["target_field_names"], ["p", "P", "c"])

    def test_tampering_is_rejected(self):
        self.rejects(lambda d: d["records"][0].update(raw_equal_bytes=352))
        self.rejects(lambda d: d["records"][1]["non_relocation_difference_offsets"].pop())
        self.rejects(lambda d: d["records"][0].update(target_field_names=["p", "q", "c"]))
        self.rejects(lambda d: d["records"][1]["relocations"].pop())
        self.rejects(lambda d: d["records"][0].update(end=d["records"][0]["end"] - 1))
        self.rejects(lambda d: d["copies"][0].update(raw_equal_bytes=360))
        self.rejects(lambda d: d["copies"][2].update(component="abci"))
        self.rejects(lambda d: d["copies"].pop())

    def test_registered_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/deps-pc-serialize.json").read_bytes())
        self.assertEqual(shard["windows"], self.m["windows"](self.doc))
        for w in shard["windows"]:
            self.assertIn("partial", w["label"])
        self.assertEqual([w["component"] for w in shard["windows"]], ["abci"] * 4 + ["exchange"] * 2)


if __name__ == "__main__":
    unittest.main()
