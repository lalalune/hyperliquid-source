"""RE-009 #3923: state setup placement and negative controls for node #115."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-abci-state-setup-placement"
spec = importlib.util.spec_from_file_location("abci_state_placement", PACKET / "place.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


class StateSetupPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = p.source.Elf(p.source.TARGET)
        cls.body = (p.ORIGINAL / "bodies.bin").read_bytes()
        cls.record, = p.source.committed()[0]["records"]
        cls.slots = p.got_slots(cls.image)
        cls.fields = p.resolve(cls.record, cls.slots)
        cls.target = cls.image.read(p.START, 2701)

    def test_complete_replay(self):
        body, report = p.replay(self.image)
        self.assertEqual(body, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(report, json.loads((PACKET / "comparison.json").read_bytes()))
        row, = report["records"]
        self.assertEqual((row["raw_equal_before"], row["raw_equal_after"]), (2667, 2701))

    def test_registry_keeps_both_comparisons(self):
        db = p.source.byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, db)
        current, = (w for w in db["windows"] if w["id"] == self.record["id"])
        placed = chain.pinned(current, lambda w: w["source"]["path"] == str(
            (PACKET / "placed.bin").relative_to(ROOT).as_posix()))
        self.assertEqual(placed["component"], "abci")
        self.assertFalse(placed.get("relocations"))
        self.assertTrue(chain.compare(placed)["raw_equal"])
        original = placed["prior_candidate"]
        self.assertEqual(original["source"]["body_sha256"], p.source.sha(self.body))
        self.assertEqual(chain.compare(original)["raw_equal_bytes"], 2667)

    def test_each_destination_matters(self):
        for field in self.fields:
            with self.subTest(offset=field["offset"]):
                wrong = [dict(f, address=f["address"] + (f is field)) for f in self.fields]
                self.assertNotEqual(p.place(self.body, wrong), self.target)

    def test_missing_or_ambiguous_slot(self):
        slot, = self.slots["memcpy"]
        for slots in ([], [slot, slot + 8]):
            with self.assertRaises(ValueError):
                p.resolve(self.record, {**self.slots, "memcpy": slots})

    def test_wrong_drop_target(self):
        sites = [dict(s, destination="563e6b1") if s["symbol"] == p.DROP else s
                 for s in self.record["sites"]]
        with self.assertRaises(ValueError):
            p.resolve(dict(self.record, sites=sites), self.slots)

    def test_no_replacement_outside_fields(self):
        changed = bytes([self.body[0] ^ 1]) + self.body[1:]
        self.assertNotEqual(p.place(changed, self.fields), self.target)
        with self.assertRaises(ValueError):
            p.place(self.body, self.fields + self.fields[:1])
