"""Placement controls for the node #115 cross-CGU bincode-fork codecs. Nothing captured executes."""
import copy
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = ROOT / "research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements"


class CrossCguPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "rebuild.py"))
        cls.image = cls.v["Image"]((ROOT / cls.v["TARGET"]).read_bytes())
        cls.facts = json.loads((PACKET / "facts.json").read_bytes())
        cls.inputs = json.loads((PACKET / "inputs.json").read_bytes())
        cls.bodies = (PACKET / "source-code.bin").read_bytes()
        cls.committed = json.loads((PACKET / "linked-comparison.json").read_bytes())

    def link(self, facts=None, bodies=None):
        return self.v["link"](self.image, facts or self.facts, bodies or self.bodies, self.inputs)

    def edited(self, role, **change):
        facts = copy.deepcopy(self.facts)
        field = next(r for w in facts["windows"] for r in w["relocations"] if r["role"] == role)
        field.update(change)
        return facts

    def test_committed_report_and_controls(self):
        report, linked, plan = self.link()
        counts = self.v["controls"](self.image, self.facts, linked, report, plan)
        self.assertEqual(self.committed, {**report, "controls": counts})
        self.assertEqual((PACKET / "linked-code.bin").read_bytes(), linked)
        self.assertTrue(all(counts.values()))

    def test_only_the_anchor_stays_masked(self):
        masked = [w for w in self.committed["windows"] if not w["raw_equal"]]
        self.assertEqual([hex(self.v["ANCHOR"])], [w["start"] for w in masked])
        self.assertEqual([236, 260, 284], [r["offset"] for r in masked[0]["residual"]])

    def test_every_raw_equal_body_is_registered(self):
        """Another packet may hold a row, but only with the same body and no masked field."""
        rows = {r["start"]: r for r in byte_progress.load_registry(ROOT)["windows"]}
        raw = {int(w["start"], 16): w for w in self.committed["windows"] if w["raw_equal"]}
        self.assertEqual(28, len(raw))
        for va, window in raw.items():
            self.assertIsNone(rows[va].get("relocations"))
            self.assertEqual(window["target_sha256"], rows[va]["source"]["body_sha256"])
        own = {va for va, r in rows.items() if r["source"]["path"].startswith(str(PACKET.relative_to(ROOT)))}
        self.assertTrue(own)
        self.assertLessEqual(own, set(raw))

    def test_wrong_location_is_rejected(self):
        for change in ({"line": 79}, {"column": 8}, {"path": "z_forks/bincode-fork/src/enc/writf.rs"}):
            with self.subTest(change), self.assertRaises((ValueError, IndexError)):
                self.link(self.edited("location", **change))

    def test_wrong_jump_table_is_rejected(self):
        labels = next(r for w in self.facts["windows"] for r in w["relocations"] if r["role"] == "jump_table")["labels"]
        for bad in ([labels[0] + 1, *labels[1:]], labels[::-1]):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, "jump table"):
                self.link(self.edited("jump_table", labels=bad))

    def test_wrong_integer_type_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "differs after placement"):
            self.link(self.edited("invalid_slot", integer="y"))

    def test_wrong_writer_type_is_rejected(self):
        facts = copy.deepcopy(self.facts)
        window = next(w for w in facts["windows"] if w["start"] == 0x58222e0)
        window["relocations"][0]["writer"] = "SizeWriter"
        with self.assertRaisesRegex(ValueError, "differs after placement"):
            self.link(facts)

    def test_corrupt_source_body_is_rejected(self):
        bad = bytearray(self.bodies)
        bad[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "source body"):
            self.link(bodies=bytes(bad))

    def test_wrong_target_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "target digest"):
            self.v["Image"](self.image.data[:-1] + b"\xff")


if __name__ == "__main__":
    unittest.main()
