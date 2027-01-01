"""Placement controls for six node #115 container decoders with owned elements. Nothing captured executes."""
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = ROOT / "research/work-items/RE-005-node115-bincode-fork-owned-element-decoders"


class OwnedElementDecoders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "rebuild.py"))
        cls.facts = json.loads((PACKET / "facts.json").read_bytes())
        cls.bodies = (PACKET / "source-code.bin").read_bytes()
        cls.linker = cls.v["Linker"](cls.facts, cls.bodies)
        cls.committed = json.loads((PACKET / "linked-comparison.json").read_bytes())

    def fresh(self):
        return self.v["Linker"](json.loads(json.dumps(self.facts, sort_keys=True)), self.bodies)

    def test_committed_report(self):
        report, linked = self.linker.link()
        self.assertEqual(self.committed, json.loads(json.dumps(report, sort_keys=True)))
        self.assertEqual((PACKET / "linked-code.bin").read_bytes(), linked)
        rows = report["windows"]
        self.assertEqual((6, 4086), (len(rows), len(linked)))
        self.assertEqual((83, 22), (sum(len(w["sites"]) for w in rows), sum(len(w["relocations"]) for w in rows)))
        self.assertFalse(any(w["raw_equal"] for w in rows))

    def test_destinations_do_not_depend_on_the_measured_fields(self):
        before = self.linker.plans()
        other = self.fresh()
        data = bytearray(other.im.data)
        for row in other.rows + [dict(start=hex(rec["start"]), relocations=rec["relocations"]) for rec, _ in other.prior.rows]:
            for rel in row["relocations"]:
                at = other.im.off(int(row["start"], 16) + rel["offset"])
                data[at:at + 4] = b"\xff\xff\xff\x7f"
        other.im.data = bytes(data)
        self.assertEqual(before, other.plans())

    def test_slot_order_rejects_another_layout(self):
        other = self.fresh()
        other.layouts["0x232dae0"] = dict(align=8, size=24)
        with self.assertRaisesRegex(ValueError, "0 assignments"):
            other.ordered_slots()

    def test_slot_order_rejects_an_earlier_outside_user(self):
        other = self.fresh()
        other.prior.slot_users = lambda slot: {0x1000}
        with self.assertRaisesRegex(ValueError, "earlier outside"):
            other.ordered_slots()

    def test_nearest_rules_reject_a_distant_body(self):
        for rule in (self.linker.location, self.linker.scalar):
            with self.assertRaisesRegex(ValueError, "refund Location|u64 decoder"):
                rule((0x232dd30 + 0x5824340) // 2)

    def test_a_unique_equal_body_would_misplace_dying_next(self):
        im, site = self.linker.im, 0x232b4e0 + 807
        called = site + 4 + int.from_bytes(im.data[im.off(site):im.off(site) + 4], "little", signed=True)
        self.assertEqual(0x2447f90, called)
        self.assertEqual(len(im.body(0x153c200)), len(im.body(called)))
        self.assertNotEqual(im.body(0x153c200)[:64], im.body(called)[:64])

    def test_every_body_is_registered_once(self):
        """0x232c140 and 0x5825670 are registered by RE-005-i3907-serialization-drop-and-vec-decode-wave1."""
        rows = [r for r in byte_progress.load_registry(ROOT)["windows"] if r["target"] == "node115"]
        for i, w in enumerate(self.committed["windows"]):
            row, = [r for r in rows if r["start"] < int(w["end"], 16) and int(w["start"], 16) < r["end"]]
            self.assertEqual((int(w["start"], 16), int(w["end"], 16)), (row["start"], row["end"]))
            if row["evidence"].startswith(str(PACKET.relative_to(ROOT))):
                self.assertEqual(w["linked_sha256"], row["source"]["body_sha256"])
                self.assertEqual(["windows", i, "relocations"], row["relocations"]["pointer"])
            elif w["start"] in ("0x232c140", "0x5825670"):
                pass
            else:
                self.assertIsNone(row.get("relocations"))
                self.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"])
                prior = row["prior_candidate"]
                self.assertEqual(w["linked_sha256"], prior["source"]["body_sha256"])
                self.assertEqual(["windows", i, "relocations"], prior["relocations"]["pointer"])


if __name__ == "__main__":
    unittest.main()
