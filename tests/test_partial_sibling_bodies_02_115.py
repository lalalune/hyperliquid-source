"""Controls for the second node #115 qualified-sibling-body pass (issue #11389)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-partial-sibling-bodies-02"
WINDOW_ID = "node115-i3929-hse2-2ebb420"


class ScopedSiblingBodies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())

    def test_record_and_scope(self):
        total = self.m["verify"](self.doc)
        self.assertEqual(
            (total["windows"], total["bytes"], total["raw_equal_bytes"],
             total["distinct_bodies"], total["vendored-crates"]),
            (1, 648, 607, 1, 1),
        )
        self.assertEqual(self.doc["search"], {
            "partial windows": 463,
            "no equal qualified body": 447,
            "outside vendored-crates scope": 15,
        })
        row = self.doc["records"][0]
        self.assertEqual(row["id"], WINDOW_ID)
        self.assertEqual(row["function"], "serde_core::ser::SerializeMap::serialize_entry")
        self.assertEqual((row["start"], row["end"], row["sibling_start"]),
                         (0x2EBB420, 0x2EBB6A8, 0x5099CD0))
        self.assertEqual((row["literal_bytes"], row["replaced_differences"],
                          row["equal_destinations"], len(row["relocations"])),
                         (596, 7, 1, 13))

    def test_changed_records_are_rejected(self):
        edits = (
            lambda r: r["relocations"][0].update(offset=r["relocations"][0]["offset"] + 1),
            lambda r: r["relocations"].pop(),
            lambda r: r.update(end=r["end"] - 1),
            lambda r: r.update(equal_destinations=r["equal_destinations"] + 1),
            lambda r: r.update(source_offset=r["source_offset"] + 1),
            lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1),
            lambda r: r.update(source_body_sha256="0" * 64),
        )
        for edit in edits:
            with self.subTest(edit=edit):
                doc = copy.deepcopy(self.doc)
                edit(doc["records"][0])
                with self.assertRaises(ValueError):
                    self.m["verify"](doc)

    def test_registration_preserves_rejected_candidate(self):
        registry = self.m["load_registry"](ROOT)
        typed = next(w for w in registry["windows"] if w["id"] == WINDOW_ID)
        packet = "research/work-items/RE-002-node115-serde-spot-asset-context"
        self.assertEqual(typed["evidence"], f"{packet}/comparison.json")
        self.assertEqual(typed["source"]["path"], f"{packet}/bodies.bin")
        self.assertEqual(typed["source"]["offset"], 0)
        self.assertEqual(typed["source"]["length"], 648)
        self.assertIn("Vec<typed::SpotAssetCtxApi>", typed["label"])
        row = typed["prior_candidate"]
        for key in ("id", "start", "end", "target", "target_body_sha256", "component", "dependency"):
            self.assertEqual(typed[key], row[key])
        self.assertEqual(self.m["body"](typed["source"], 648), self.m["body"](row["source"], 648))
        self.assertEqual(self.m["relocations"](typed), self.m["relocations"](row))
        self.assertEqual(row, dict(self.m["windows"](self.doc)[WINDOW_ID],
                                   prior_candidate=row["prior_candidate"]))
        proof = json.loads((ROOT / typed["evidence"]).read_bytes())["records"][0]
        self.assertEqual(proof["symbol"], typed["label"])
        self.assertEqual(proof["source_body_sha256"], typed["source"]["body_sha256"])
        self.assertIn([0x2F16040, 21, 0x2EBB420], proof["typed_edges"])
        for offset in (221, 295):
            self.assertIn([0x2EBB420, offset, 0x2ED7F30], proof["typed_edges"])
            self.assertIn([offset, 0x2ED7F30, 0x51CCFC0], proof["sibling_edges"])
        self.assertEqual(row["evidence"], f"{self.m['REL']}/census.json")
        self.assertEqual(row["dependency"], "vendored-crates")
        self.assertIn("type not identified", row["label"])
        prior = row["prior_candidate"]
        record = self.doc["records"][0]
        self.assertEqual(prior["source"]["body_sha256"], record["replaced_source_body_sha256"])
        data, shift, _, _ = self.m["node"]()
        target = data[record["start"] + shift:record["end"] + shift]
        old = self.m["compare"](self.m["body"](prior["source"], 648), target,
                                self.m["relocations"](prior))
        self.assertFalse(old["relocation_qualified"])
        self.assertEqual(len(old["non_relocation_difference_offsets"]), 7)

    def test_new_source_is_a_qualified_sibling_not_target_transplant(self):
        row = self.doc["records"][0]
        source_path = ROOT / row["source_path"]
        self.assertEqual(source_path.parts[-2], "RE-008-node115-staking-record-writers")
        self.assertNotEqual(row["source_body_sha256"], row["target_body_sha256"])
        self.assertNotEqual(row["source_body_sha256"], row["replaced_source_body_sha256"])
        source = self.m["body"]({
            "path": row["source_path"], "encoding": row["source_encoding"],
            "offset": row["source_offset"], "length": 648,
            "body_sha256": row["source_body_sha256"],
        }, 648)
        sibling = self.m["match"](source, row["sibling_start"], row["relocations"])
        self.assertIsNotNone(sibling)
        self.assertTrue(sibling[0]["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
