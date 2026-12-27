"""Replay of RE-009-i3923-l1-linked-digest-115: saved bodies, operands, corruption controls and registration."""
import hashlib
import importlib.util
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-009-i3923-l1-linked-digest-115'
RANGES = [(0x457CF60, 0x457D46F)]


class LinkedDigest(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-l1-linked-digest-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'harness/.gitignore', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/allocator/Cargo.toml', 'harness/allocator/src/lib.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/digest/Cargo.toml', 'harness/digest/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'source_controls.py', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_saved_packet(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--controls'], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn('0x457cf60 1295 bytes 1148 raw equal 37 fields', out.stdout)
        self.assertIn('controls rejected: 8', out.stdout)

    def test_start_value(self):
        spec = importlib.util.spec_from_file_location('linked_digest_verify', PACKET / 'verify.py')
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        words = struct.unpack('<8I', verify.Node().read(0x457AE0, 32))
        self.assertEqual(words, (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19))

    def test_registered_once(self):
        windows = byte_progress.load_registry(ROOT)['windows']
        for start, end in RANGES:
            rows = [w for w in windows if w['start'] < end and w['end'] > start]
            self.assertEqual([(w['start'], w['end'], w['component']) for w in rows], [(start, end, 'abci')])


if __name__ == '__main__':
    unittest.main()
