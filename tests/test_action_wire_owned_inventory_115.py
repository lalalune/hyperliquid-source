import csv
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-action-wire-owned-inventory"


class OwnedInventory(unittest.TestCase):
    def test_rebuild_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "inventory.py"), "--self-test"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout.count("rejected"), 4)

    def test_count_only_independently_classified_functions(self):
        classes = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["classes"]
        rows = []
        for name in ("inventory.tsv", "candidates.tsv"):
            with (PACKET / name).open() as handle:
                rows += csv.DictReader(handle, delimiter="\t")
        self.assertEqual(len(rows), sum(c["functions"] for c in classes.values()))
        progress = json.loads((ROOT / "research/progress.json").read_text(encoding='utf-8'))["components"]["action-wire"]
        # This older candidate list cannot establish a denominator. The
        # subsequent function inventory has a separate rule for private callees.
        inventory = PACKET.with_name("RE-010-node115-action-wire-function-inventory")
        self.assertIn(str(inventory.relative_to(ROOT) / "README.md"), progress["evidence"])
        with (inventory / "inventory.tsv").open() as handle:
            classified = list(csv.DictReader(handle, delimiter="\t"))
        counted = {r["start_va"]: r for r in classified if r["set"] in ("A", "B", "C", "M")}
        summary = json.loads((inventory / "summary.json").read_text(encoding='utf-8'))["total_function_windows"]
        newer = json.loads((PACKET.with_name("RE-010-node115-action-wire-binary-inventory") / "summary.json").read_text(encoding='utf-8'))
        self.assertEqual(newer["total_function_windows"]["functions"], progress["total_function_windows"])
        self.assertEqual(len(counted), summary["functions"])
        self.assertEqual(sum(int(r["size"]) for r in counted.values()), summary["bytes"])
        self.assertFalse(progress["gates"]["identity"])

        # The SendMultiSig type builder and its former caller-only helper
        # now have registered bodies. Check both extents against the signer packet.
        old, = [r for r in rows if r["start"] == "0x41c5490"]
        self.assertEqual(old["class"], "caller-only")
        helper = counted[old["start"]]
        self.assertEqual((helper["end_va"], helper["size"]), (old["end"], old["size"]))
        packet = PACKET.with_name("RE-010-node115-action-signer-entry")
        records = json.loads((packet / "records.json").read_bytes())["records"]
        for start in (0x3bca050, 0x41c5490):
            record, = [r for r in records if r["start"] == start]
            entry = counted[hex(start)]
            self.assertEqual((entry["set"], entry["rule"]), ("A", "registered"))
            self.assertEqual(entry["note"], f"node115-fp-action-wire-entry-{start:x}")
            self.assertEqual(int(entry["end_va"], 16), record["end"])
            self.assertEqual(int(entry["size"]), record["end"] - start)

    def test_payload_field_visitors_moved(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "payload_moves.py"), "--self-test"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout[-2000:] + run.stderr)
        self.assertIn("payload moves 172 table matches registry carries 172", run.stdout)


if __name__ == "__main__":
    unittest.main()
