"""RE-012 #3927: the relocation fields of the compared node-runtime windows."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-relocation-audit"


class NodeRuntimeRelocationAudit115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'offline.log', 'records.json', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_fields_and_changed_inputs(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("windows 834, windows without a finding 830", run.stdout)
        self.assertIn("PASS, 8 of 8 changed inputs noticed", run.stdout)


if __name__ == "__main__":
    unittest.main()
