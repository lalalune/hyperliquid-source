import csv
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-009-node115-abci-function-inventory"
TARGET = ROOT / "artifacts/node/115/hl-node"


class AbciFunctionInventory115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'checks.py', 'inventory.py', 'inventory.tsv', 'offline.log', 'refresh.log', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_startup_pair_belongs_to_node_runtime(self) -> None:
        with (PKT / "inventory.tsv").open() as source:
            rows = list(csv.DictReader(source, delimiter="\t"))
        pair = [r for r in rows if r["set"] == "node-runtime" and r["rule"] == "lead-decision"]
        self.assertEqual([(r["start_va"], int(r["size"])) for r in pair],
                         [("0x2ae41e0", 11142), ("0x2cde430", 10657)])
        for row in pair:
            self.assertEqual(row["owners_owner"], "component:node-runtime")
            self.assertEqual(row["note"], "abci:2 node-runtime:8")
        totals = json.loads((PKT / "summary.json").read_text())["by_rule"]["node-runtime lead-decision"]
        self.assertEqual((totals["functions"], totals["bytes"]), (2, 21799))

    def test_state_setup_and_startup_have_one_owner(self) -> None:
        runtime = PKT.parent / "RE-012-node115-node-runtime-function-inventory"
        owners = {}
        for packet, name in ((PKT, "abci"), (runtime, "node-runtime")):
            with (packet / "inventory.tsv").open() as table:
                for row in csv.DictReader(table, delimiter="\t"):
                    if row["set"] in ("A", "B", "C", "M"):
                        va = int(row["start_va"], 16)
                        self.assertNotIn(va, owners, hex(va))
                        owners[va] = name
        self.assertEqual(owners[0x548ce30], "abci")
        for va in (0x2ae41e0, 0x2cde430):
            self.assertEqual(owners[va], "node-runtime")

    def test_progress_denominator_matches_inventory(self) -> None:
        total = json.loads((PKT / "summary.json").read_text())["total_function_windows"]
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["abci"]
        self.assertEqual(row["total_function_windows"], total["functions"])
        self.assertEqual(row["raw_equal_bodies"], total["raw_equal"])
        self.assertEqual(row["normalized_only_bodies"], total["normalized_only"])
        self.assertLessEqual(row["raw_equal_bodies"] + row["normalized_only_bodies"], total["functions"])
        self.assertFalse(row["gates"]["identity"])

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_against_binary(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        out = json.loads(proc.stdout)
        self.assertEqual(out["failure_count"], 0)
        self.assertTrue(all(out["negative_controls"].values()))


if __name__ == "__main__":
    unittest.main()
