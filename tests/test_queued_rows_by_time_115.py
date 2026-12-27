import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-queued-rows-by-time"
TARGET = ROOT / "artifacts/node/115/hl-node"


class QueuedRowsByTimeTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-queued-rows-by-time/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/jem/src/lib.rs', 'harness/src/bin/flat.rs', 'harness/src/bin/keep.rs', 'harness/src/inc/l1.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_bodies_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 3 functions 3249 bytes", run.stdout)
        self.assertIn("controls rejected: 20 not applicable: 7", run.stdout)


if __name__ == "__main__":
    unittest.main()
