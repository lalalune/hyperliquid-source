"""Placement controls for 13 residual node #115 serialization bodies. Nothing captured executes."""
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = ROOT / "research/work-items/RE-005-node115-bincode-fork-residual-reloc-placements"


class ResidualPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "rebuild.py"))
        cls.linker = cls.v["Linker"]()
        cls.committed = json.loads((PACKET / "linked-comparison.json").read_bytes())
        cls.lines = cls.committed["source_lines"]

    def test_committed_report(self):
        report, linked = self.linker.link(self.lines)
        self.assertEqual(self.committed, json.loads(json.dumps(report, sort_keys=True)))
        self.assertEqual((PACKET / "linked-code.bin").read_bytes(), linked)
        self.assertEqual((13, 1691, 31), (len(report["windows"]), len(linked), sum(w["placed"] for w in report["windows"])))
        self.assertTrue(all(w["raw_equal"] for w in report["windows"]))

    def test_destinations_do_not_depend_on_the_measured_fields(self):
        before = [self.linker.plan(r, self.lines) for r in self.linker.records]
        other = self.v["Linker"]()
        data = bytearray(other.im.data)
        for rec in other.records:
            for rel in rec["relocations"]:
                at = other.im.off(rec["start"] + rel["offset"])
                data[at:at + 4] = b"\xff\xff\xff\x7f"
        other.im.data = bytes(data)
        self.assertEqual(before, [other.plan(r, self.lines) for r in other.records])

    def test_remaining_copy_rule_needs_an_unused_copy(self):
        linker = self.v["Linker"]()
        linker.outside_users = lambda va: [0x1000]
        with self.assertRaisesRegex(ValueError, "another user"):
            linker.literals()

    def test_element_count_messages_are_not_copies(self):
        self.assertEqual([0x4814d0], self.linker.literal_copies("struct TransactionSignedWire"))

    def test_every_body_is_registered(self):
        rows = {r["start"]: r for r in byte_progress.load_registry(ROOT)["windows"]}
        for w in self.committed["windows"]:
            row = rows[int(w["start"], 16)]
            self.assertIsNone(row.get("relocations"))
            self.assertEqual(w["target_sha256"], row["source"]["body_sha256"])


if __name__ == "__main__":
    unittest.main()
