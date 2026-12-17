"""Recorded comparison for the four #115 name-checked request wrappers."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-015-node115-info-api-identity-batch-4"


class InfoApiIdentityBatch4Test(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, PACKET / "verify.py", "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("11 negative controls rejected", run.stdout)
        self.assertIn("PASS: 4 FDEs, 3343 B compared, 3059 raw-equal", run.stdout)

    def test_registered_windows_use_this_packet(self):
        registry = load_registry(ROOT)
        rows = {r["start"]: r for r in registry["windows"]}
        for record in json.loads((PACKET / "records.json").read_text())["records"]:
            row = rows[record["start"]]
            self.assertEqual((row["id"], row["end"], row["component"]),
                             (record["id"], record["end"], "info-api"))
            self.assertEqual(row["target_body_sha256"], record["target_sha256"])


if __name__ == "__main__":
    unittest.main()
