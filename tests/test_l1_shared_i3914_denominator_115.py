import csv
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-denominator"
FIRST_PARTY = ("proved-compared", "proved-uncompared", "lead-compared", "lead-uncompared", "owned-here-registered-elsewhere")


class L1SharedDenominator115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_summary_follows_inventory(self):
        rows = list(csv.DictReader((PACKET / "inventory.tsv").open(), delimiter="\t"))
        summary = json.loads((PACKET / "summary.json").read_text())
        states = {}
        for r in rows:
            s = states.setdefault(r["state"], {"functions": 0, "bytes": 0})
            s["functions"] += 1
            s["bytes"] += int(r["size"])
        self.assertEqual(states, summary["states"])
        fp = [r for r in rows if r["state"] in FIRST_PARTY]
        proved = [r for r in fp if r["owner_class"] == "proved"]
        self.assertEqual(summary["first_party_lower_bound"], {"functions": len(proved), "bytes": sum(int(r["size"]) for r in proved)})
        self.assertEqual(summary["first_party_upper_bound"], {"functions": len(fp), "bytes": sum(int(r["size"]) for r in fp)})
        self.assertEqual(len({r["start"] for r in rows}), len(rows))

    def test_states_are_consistent(self):
        for r in csv.DictReader((PACKET / "inventory.tsv").open(), delimiter="\t"):
            if r["state"].startswith("proved"):
                self.assertEqual((r["owner"], r["owner_class"]), ("component:l1-shared", "proved"))
            if r["state"].endswith("-compared"):
                self.assertEqual(r["registered_component"], "l1-shared")
            if r["state"].endswith("-uncompared"):
                self.assertEqual(r["window"], "")
            if r["state"] == "registered-here-owned-elsewhere":
                self.assertNotEqual(r["owner"], "component:l1-shared")


if __name__ == "__main__":
    unittest.main()
