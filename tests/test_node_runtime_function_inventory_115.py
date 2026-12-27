import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-012-node115-node-runtime-function-inventory"
TARGET = ROOT / "artifacts/node/115/hl-node"


class NodeRuntimeFunctionInventory115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-function-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'checks.py', 'copy-callers.log', 'copy_callers.py', 'inventory.py', 'inventory.tsv', 'offline.log', 'refresh.log', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_progress_denominator_matches_inventory(self) -> None:
        total = json.loads((PKT / "summary.json").read_text())["total_function_windows"]
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["node-runtime"]
        self.assertEqual(row["total_function_windows"], total["functions"])
        self.assertEqual(row["raw_equal_bodies"], total["raw_equal"])
        self.assertEqual(row["normalized_only_bodies"], total["normalized_only"])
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
