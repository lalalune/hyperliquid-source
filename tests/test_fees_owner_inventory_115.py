"""Binary-backed owner inventory of the fees component on node 115 (issue 3913)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-fees-owner-inventory"


def load_inventory():
    spec = importlib.util.spec_from_file_location("fees_owner_inventory", HERE / "inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeesOwnerInventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inv = load_inventory()
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(data).hexdigest() == cls.inv.SHA
        cls.img = cls.inv.Image(data)
        cls.records = json.loads((HERE / "records.json").read_text())
        cls.seeds = json.loads((HERE / "seeds.json").read_text())

    def test_recorded_functions_match_the_image(self):
        evidence = self.inv.direct_evidence(self.img)
        for row in self.records["functions"]:
            start = int(row["start"], 16)
            self.assertEqual(self.img.ends[start] - start, row["bytes"])
            callers = [hex(c) for c in sorted(self.img.callers(start))][:8]
            self.assertEqual(callers, row["callers"], row["start"])
            self.assertEqual(evidence.get(start, []), row.get("direct", []), row["start"])

    def test_seeds_and_witnesses_hold(self):
        self.inv.load_seeds(self.img, self.seeds)
        self.inv.check_witness(self.img, json.loads((HERE / "other-owners.json").read_text()))

    def test_wrong_seed_or_witness_is_rejected(self):
        bad = copy.deepcopy(self.seeds)
        bad["field_roots"][0]["key"] = "referrer_states"
        with self.assertRaises(ValueError):
            self.inv.load_seeds(self.img, bad)
        bad = copy.deepcopy(self.seeds)
        bad["field_roots"][0]["start"] = "0x414f2d0"
        with self.assertRaises(ValueError):
            self.inv.load_seeds(self.img, bad)
        with self.assertRaises(ValueError):
            self.inv.check_witness(self.img, {"0x180df90": {"loads": "0x64768d8", "text": "l1/src/spot_meta.rs"}})

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fees-owner-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'inventory.py', 'leads.txt', 'offline.log', 'other-owners.json', 'records.json', 'seeds.json'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ")
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), want, name)


if __name__ == "__main__":
    unittest.main()
