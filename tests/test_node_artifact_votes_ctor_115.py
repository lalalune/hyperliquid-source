"""RE-001-i3924-node-artifact-votes-ctor: the stored body replays against node 115 and corrupted inputs are rejected."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V = ROOT / 'research/work-items/RE-001-i3924-node-artifact-votes-ctor/verify.py'
NODE = ROOT / 'artifacts/node/115/hl-node'


@unittest.skipUnless(NODE.exists(), 'node 115 unavailable')
class Packet(unittest.TestCase):
    def test_replay_and_controls(self):
        r = subprocess.run([sys.executable, '-B', str(V), '--controls'], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('0x1506c80 447 bytes 421 raw equal 7 fields 28 lsda', r.stdout)
        self.assertIn('verified 1 functions 447 bytes', r.stdout)
        self.assertIn('controls rejected: 6', r.stdout)

    def test_manifest(self):
        here = V.parent
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3924-node-artifact-votes-ctor/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'control.py', 'harness/artifacts/Cargo.lock', 'harness/artifacts/Cargo.toml', 'harness/artifacts/b/Cargo.toml', 'harness/artifacts/b/src/main.rs', 'harness/artifacts/l/Cargo.toml', 'harness/artifacts/l/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (here / 'MANIFEST.sha256').read_text().splitlines():
            digest, path = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((here / path).read_bytes()).hexdigest(), digest, path)


if __name__ == '__main__':
    unittest.main()
