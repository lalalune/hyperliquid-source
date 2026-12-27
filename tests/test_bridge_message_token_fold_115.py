import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-bridge-message-token-fold-115"


class BridgeMessageTokenFold(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'callers.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/probe.rs', 'offline.log', 'README.md', 'records.json', 'specs.json', 'variant.py', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"], capture_output=True, text=True
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count("control rejected"), 8)
        self.assertIn("bridge: 1 windows, 287 bytes, 267 raw-equal, 0 differences", run.stdout)


if __name__ == "__main__":
    unittest.main()
