"""RE-007 #3916: the risk function inventory, rechecked against the captured bytes."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-007-node115-risk-function-inventory"


class RiskFunctionInventory115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-function-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'calltargets.py', 'calltargets.tsv', 'inventory.tsv', 'inventory_v2.py', 'inventory_v2.tsv', 'offline.log', 'recount.py', 'recount.tsv', 'unwind_gap.py', 'unwind_gap.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("rows 1324 verified", run.stdout)
        self.assertEqual(run.stdout.count("rejected "), 7)


if __name__ == "__main__":
    unittest.main()
