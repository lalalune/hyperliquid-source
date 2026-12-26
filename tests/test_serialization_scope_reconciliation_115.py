import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-scope-reconciliation"


class SerializationScopeReconciliation115Tests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual({line.split()[1] for line in lines if line.strip()}, {'README.md', 'offline.log', 'reconcile.py', 'reconcile.tsv'})
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_reconcile(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "reconcile.py"), "--no-registry"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("rows 259; mapped serialization 209; closure serialization 192", out.stdout)
        self.assertIn(" 142   63992 B  both", out.stdout)


if __name__ == "__main__":
    unittest.main()
