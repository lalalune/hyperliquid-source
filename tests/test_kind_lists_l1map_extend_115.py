"""RE-001-i3924-kind-lists-l1map-extend: the stored body replays against node 115 and corrupted inputs are rejected."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V = ROOT / 'research/work-items/RE-001-i3924-kind-lists-l1map-extend/verify.py'
NODE = ROOT / 'artifacts/node/115/hl-node'


@unittest.skipUnless(NODE.exists(), 'node 115 unavailable')
class Packet(unittest.TestCase):
    def test_replay_and_controls(self):
        r = subprocess.run([sys.executable, '-B', str(V), '--controls'], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('0x2cf9c20 602 bytes 596 raw equal 2 fields 0 lsda', r.stdout)
        self.assertIn('0x4d52900 602 bytes 596 raw equal 2 fields 0 lsda', r.stdout)
        self.assertIn('verified 2 functions 1204 bytes', r.stdout)
        self.assertIn('controls rejected: 8', r.stdout)

    def test_manifest(self):
        here = V.parent
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3924-kind-lists-l1map-extend/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'control.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/up/Cargo.toml', 'harness/up/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (here / 'MANIFEST.sha256').read_text().splitlines():
            digest, path = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((here / path).read_bytes()).hexdigest(), digest, path)


if __name__ == '__main__':
    unittest.main()
