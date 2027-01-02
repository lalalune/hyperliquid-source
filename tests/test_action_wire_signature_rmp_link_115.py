"""RE-005 #3912, independently place both Signature serializers."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3912-signature-rmp-link"
sys.path.insert(0, str(HERE))
import signature_placement as placement


class SignaturePlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = placement.model.load_image(placement.TARGET, placement.SHA)
        cls.report, cls.bodies = placement.analyze(cls.node)
        cls.compiler = json.loads((HERE / "compiler.json").read_bytes())

    def test_replay_and_field_scope(self):
        self.assertEqual(self.report, json.loads((HERE / "placements.json").read_bytes()))
        for kind, old_count, peer_count in (("collection", 356, 9), ("sequence", 357, 6)):
            row = self.report["writers"][kind]
            peers = [p for pair in row["peers"].values() for p in pair]
            self.assertEqual(len({p["start"] for p in peers}), peer_count)
            self.assertTrue(all(placement.outside(p["start"], p["end"]) for p in peers))
            self.assertEqual(row["before"]["raw_equal_bytes"], old_count)
            self.assertEqual(row["after"]["raw_equal_bytes"], 389)
            self.assertEqual(row["after"]["relocation_bytes"], 0)
            self.assertEqual(self.bodies[kind], bytes.fromhex((HERE / (kind + ".hex")).read_text(encoding='utf-8')))
            offsets = [f["offset"] for f in self.compiler[kind]["fields"]]
            self.assertEqual(row["rejected_shifts"], offsets)
            fields = {off + i for off in offsets for i in range(4)}
            self.assertEqual(len(fields), 44)
            self.assertLessEqual(set(row["before"]["raw_difference_offsets"]), fields)

    def test_corrupted_or_duplicate_peers(self):
        for kind, row in self.report["writers"].items():
            fields = self.compiler[kind]["fields"]
            raw = bytes.fromhex((placement.OLD / (kind + ".hex")).read_text(encoding='utf-8'))
            for role in placement.ROLES:
                bad = copy.deepcopy(row["peers"])
                bad[role][1]["destination"] += 8
                with self.assertRaisesRegex(ValueError, "peer disagreement"):
                    placement.place(row["start"], raw, fields, bad)
                bad[role][1] = bad[role][0]
                with self.assertRaisesRegex(ValueError, "peer disagreement"):
                    placement.place(row["start"], raw, fields, bad)

    def test_third_copy_has_no_agreement(self):
        # This pair rule cannot predict the old 0x2dd2be0 map writer.
        records = json.loads((placement.ALT / "comparison.json").read_bytes())["records"]
        archive = (placement.ALT / "bodies.bin").read_bytes()
        chosen = placement.choose(0x2dd2be0, records)
        a, b = placement.witnesses(self.node, chosen, archive)["write_map_len"]
        self.assertNotEqual(a["destination"], b["destination"])


if __name__ == "__main__":
    unittest.main()
