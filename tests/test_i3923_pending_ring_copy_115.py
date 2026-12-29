"""Replay of RE-009-i3923-pending-ring-copy-115: saved body, operands, corruption controls and registration."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-009-i3923-pending-ring-copy-115'


class PendingRingCopy(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-pending-ring-copy-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.bin', 'harness/.gitignore', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_saved_packet(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn('0x57d3eb0 1565 bytes, 1471 raw-equal, 29 fields bound', out.stdout)

    def test_registered_once(self):
        rows = [w for w in byte_progress.load_registry(ROOT)['windows'] if w['start'] < 0x57D44CD and w['end'] > 0x57D3EB0]
        self.assertEqual([(w['start'], w['end'], w['component']) for w in rows], [(0x57D3EB0, 0x57D44CD, 'abci')])


if __name__ == '__main__':
    unittest.main()
