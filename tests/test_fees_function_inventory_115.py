import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-node115-fees-function-inventory"
TARGET = ROOT / "artifacts/node/115/hl-node"


class FeesFunctionInventory115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fees-function-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_fees_function_inventory_115.py', 'README.md', 'checks.py', 'excluded.py', 'inventory.py', 'inventory.tsv', 'offline.log', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_progress_denominator_matches_inventory(self) -> None:
        # The binary inventory replaced this packet's count (432) as the source of the total.
        total = json.loads((PKT.parent / "RE-004-node115-fees-binary-inventory/summary.json").read_text())["total_function_windows"]
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["fees"]
        self.assertEqual(row["total_function_windows"], total["functions"])
        matched = row["raw_equal_bodies"] + row["normalized_only_bodies"]
        self.assertLessEqual(matched, total["functions"])
        if row["gates"]["identity"]:
            self.assertEqual(matched, total["functions"])

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_against_binary(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        out = json.loads(proc.stdout)
        self.assertEqual(out["failure_count"], 0)
        self.assertTrue(all(out["negative_controls"].values()))


if __name__ == "__main__":
    unittest.main()
