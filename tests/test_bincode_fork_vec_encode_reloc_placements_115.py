"""Placement controls for 19 node #115 Vec<T> decoders and encode_to_vec wrappers. Nothing captured executes."""
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = ROOT / "research/work-items/RE-005-node115-bincode-fork-vec-encode-reloc-placements"


class VecEncodePlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "rebuild.py"))
        cls.facts = json.loads((PACKET / "facts.json").read_bytes())
        cls.linker = cls.v["Linker"](cls.facts)
        cls.committed = json.loads((PACKET / "linked-comparison.json").read_bytes())

    def fresh(self):
        return self.v["Linker"](json.loads(json.dumps(self.facts, sort_keys=True)))

    def test_committed_report(self):
        report, linked = self.linker.link()
        self.assertEqual(self.committed, json.loads(json.dumps(report, sort_keys=True)))
        self.assertEqual((PACKET / "linked-code.bin").read_bytes(), linked)
        rows = report["windows"]
        self.assertEqual((19, 10171), (len(rows), len(linked)))
        self.assertEqual((8, 4981), (sum(w["raw_equal"] for w in rows), sum(w["bytes"] for w in rows if w["raw_equal"])))
        self.assertEqual(18, sum(len(w["relocations"]) for w in rows))
        self.assertTrue(all(w["raw_equal"] == (not w["relocations"]) for w in rows))

    def test_destinations_do_not_depend_on_the_measured_fields(self):
        before = self.linker.plans()
        other = self.fresh()
        data = bytearray(other.im.data)
        for rec, _ in other.rows:
            for rel in rec["relocations"]:
                at = other.im.off(rec["start"] + rel["offset"])
                data[at:at + 4] = b"\xff\xff\xff\x7f"
        other.im.data = bytes(data)
        self.assertEqual(before, other.plans())

    def test_slot_order_rejects_another_layout(self):
        other = self.fresh()
        other.facts["grow_one"]["decode_vec_with_104a8"]["size"] = 96
        with self.assertRaisesRegex(ValueError, "0 assignments"):
            other.ordered_slots()

    def test_slot_order_rejects_an_ambiguous_fit(self):
        other = self.fresh()
        every = {s for t in other.facts["grow_one"] for s in other.grow_slots(t)}
        other.grow_slots = lambda template: every
        with self.assertRaisesRegex(ValueError, "8 assignments of 7 slots"):
            other.ordered_slots()

    def test_slot_order_rejects_an_earlier_outside_user(self):
        other = self.fresh()
        other.slot_users = lambda slot: {0x1000}
        with self.assertRaisesRegex(ValueError, "earlier outside"):
            other.ordered_slots()

    def test_location_needs_agreeing_neighbours(self):
        other = self.fresh()
        with self.assertRaisesRegex(ValueError, "refund Location"):
            other.location((0x232dd30 + 0x5824340) // 2)

    def test_every_body_is_registered(self):
        rows = {r["start"]: r for r in byte_progress.load_registry(ROOT)["windows"]}
        for i, w in enumerate(self.committed["windows"]):
            row = rows[int(w["start"], 16)]
            if row["evidence"].startswith(str(PACKET.relative_to(ROOT))):
                self.assertEqual(w["linked_sha256"], row["source"]["body_sha256"])
                self.assertEqual(None if w["raw_equal"] else ["windows", i, "relocations"],
                                 row["relocations"] and row["relocations"]["pointer"])
            else:
                self.assertIsNone(row.get("relocations"))
                self.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"])
                prior = row["prior_candidate"]
                self.assertEqual(w["linked_sha256"], prior["source"]["body_sha256"])
                self.assertEqual(["windows", i, "relocations"], prior["relocations"]["pointer"])


if __name__ == "__main__":
    unittest.main()
