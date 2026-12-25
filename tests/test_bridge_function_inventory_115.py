import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3917-bridge-function-inventory"
TARGET = ROOT / "artifacts/node/115/hl-node"


class BridgeFunctionInventory115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_progress_denominator_matches_inventory(self) -> None:
        total = json.loads((PKT / "summary.json").read_text())["total_function_windows"]
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["bridge"]
        self.assertEqual(row["total_function_windows"], total["functions"])
        self.assertLessEqual(row["raw_equal_bodies"] + row["normalized_only_bodies"], total["functions"])
        self.assertFalse(row["gates"]["identity"])

    def test_dispatch_entries_and_issue_items(self) -> None:
        rows = {r.split("\t")[0]: r.split("\t") for r in (PKT / "inventory.tsv").read_text().splitlines()[1:]}
        for address in ("0x44d6400", "0x44d69f0", "0x44d7210", "0x5afedf0"):
            self.assertEqual(rows[address][3], "A")
        # Every counted function is registered. 0x514ef40 was an open row only while its caller 0x4de2150 was bridge.
        self.assertEqual([a for a, r in rows.items() if r[3] in ("B", "M", "E", "C")], [])
        self.assertNotIn("0x368c5b0", rows)
        self.assertNotIn("0x1f33910", rows)
        self.assertNotIn("0x422e0f0", rows)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_against_binary(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        out = json.loads(proc.stdout)
        self.assertEqual(out["failure_count"], 0)
        self.assertTrue(all(out["negative_controls"].values()))


if __name__ == "__main__":
    unittest.main()
