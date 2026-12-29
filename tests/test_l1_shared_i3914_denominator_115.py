import csv
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-denominator"
FIRST_PARTY = ("proved-compared", "proved-uncompared", "packet-proved-compared", "packet-proved-uncompared",
               "lead-compared", "lead-uncompared", "owned-here-registered-elsewhere")
EVIDENCE_FILES = {
    "RE-008 type family ": "research/work-items/RE-008-node115-consensus-owner-corrections/windows.tsv",
    "RawSignatureTracker writer": "research/work-items/RE-001-node115-raw-signature-tracker-owner/writers.tsv",
    "residual-ownership ": "research/work-items/RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv",
}


class L1SharedDenominator115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-l1-shared-denominator/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.py', 'derive_refs.py', 'derive_refs.tsv', 'inventory.tsv', 'offline.log', 'summary.json'])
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
        proved = [r for r in fp if r["owner_class"] == "proved" or r["state"].startswith("packet-proved")]
        self.assertEqual(summary["first_party_lower_bound"], {"functions": len(proved), "bytes": sum(int(r["size"]) for r in proved)})
        self.assertEqual(summary["first_party_upper_bound"], {"functions": len(fp), "bytes": sum(int(r["size"]) for r in fp)})
        self.assertEqual(len({r["start"] for r in rows}), len(rows))

    def test_states_are_consistent(self):
        for r in csv.DictReader((PACKET / "inventory.tsv").open(), delimiter="\t"):
            if r["state"].startswith("packet-proved"):
                self.assertNotEqual(r["owner_class"], "proved")
                self.assertNotEqual(r["packet_evidence"], "")
            if r["state"] == "registered-claim-moved-out":
                self.assertEqual(r["rule"], "registered-claim")
                self.assertNotEqual(r["registered_component"], "l1-shared")
            if r["state"].startswith("proved"):
                self.assertEqual((r["owner"], r["owner_class"]), ("component:l1-shared", "proved"))
            if r["state"].endswith("-compared"):
                self.assertEqual(r["registered_component"], "l1-shared")
            if r["state"].endswith("-uncompared"):
                self.assertEqual(r["window"], "")
            if r["state"] == "registered-here-owned-elsewhere":
                self.assertNotEqual(r["owner"], "component:l1-shared")

    def test_packet_evidence_names_the_address(self):
        files = {k: (ROOT / v).read_text() for k, v in EVIDENCE_FILES.items()}
        for r in csv.DictReader((PACKET / "inventory.tsv").open(), delimiter="\t"):
            ev = r["packet_evidence"]
            if not ev:
                continue
            start = r["start"]
            if ev.startswith("copy of "):
                start, ev = ev[len("copy of "):].split(": ", 1)
            key = next(k for k in EVIDENCE_FILES if ev.startswith(k))
            self.assertIn("\n" + start + "\t", files[key], r["start"])


    def test_sole_caller_evidence_rests_on_a_tied_caller(self):
        rows = {r["start"]: r for r in csv.DictReader((PACKET / "inventory.tsv").open(), delimiter="\t")}
        seen = 0
        for r in rows.values():
            ev = r["packet_evidence"]
            if "sole-caller-owned" not in ev:
                continue
            seen += 1
            caller = rows[ev.rsplit(" ", 1)[1].rstrip(")")]
            self.assertTrue(caller["state"].startswith(("proved", "packet-proved")), r["start"])
        self.assertGreater(seen, 0)

    def test_user_grades_rest_on_tied_users(self):
        rows = {r["start"]: r for r in csv.DictReader((PACKET / "inventory.tsv").open(), delimiter="\t")}
        seen = 0
        for r in rows.values():
            ev = r["packet_evidence"]
            if ev.startswith("copy of ") or "(tied users " not in ev:
                continue
            seen += 1
            for user in ev.rsplit(" ", 1)[1].rstrip(")").split("+"):
                self.assertTrue(rows[user]["state"].startswith(("proved", "packet-proved")), r["start"])
        self.assertGreater(seen, 0)


if __name__ == "__main__":
    unittest.main()
