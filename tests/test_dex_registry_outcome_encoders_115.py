"""Committed evidence of RE-007-i3920-dex-registry-outcome-encoders (issue 3920)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-007-i3920-dex-registry-outcome-encoders"


class OutcomeEncoderTests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual({line.split("  ", 1)[1] for line in lines if line.strip()}, {'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/main.rs', 'probe/src/wire.rs', 'README.md', 'records.json', 'spec.json', 'verify.py'})
        for line in lines:
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_committed_evidence_and_registry(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("23 windows, 12246 bytes, 12 distinct bodies", run.stdout)
        self.assertIn("rejected 11062 one-bit changes", run.stdout)
        self.assertIn("PASS 23 registered windows", run.stdout)


if __name__ == "__main__":
    unittest.main()
