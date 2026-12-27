"""Replay of RE-009-i3923-signer-remap-collectors-115: saved bodies, operands, corruption controls and registration."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-009-i3923-signer-remap-collectors-115'
RANGES = [(0x2357040, 0x2357A05), (0x5B7A830, 0x5B7B0D5)]


class SignerRemapCollectors(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-signer-remap-collectors-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'harness/.gitignore', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/allocator/Cargo.toml', 'harness/allocator/src/lib.rs', 'harness/registry/Cargo.toml', 'harness/registry/src/lib.rs', 'harness/src/l1_map.rs', 'harness/src/main.rs', 'harness/src/other.rs', 'harness/src/second.rs', 'offline.log', 'records.json', 'source_controls.py', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_saved_packet(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--controls'], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn('0x2357040 2501 bytes 2417 raw equal 23 fields', out.stdout)
        self.assertIn('0x5b7a830 2213 bytes 2137 raw equal 22 fields', out.stdout)
        self.assertIn('controls rejected: 12', out.stdout)

    def test_registered_once(self):
        windows = byte_progress.load_registry(ROOT)['windows']
        for start, end in RANGES:
            rows = [w for w in windows if w['start'] < end and w['end'] > start]
            self.assertEqual([(w['start'], w['end'], w['component']) for w in rows], [(start, end, 'abci')])


if __name__ == '__main__':
    unittest.main()
