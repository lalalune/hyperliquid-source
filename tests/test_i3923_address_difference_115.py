"""Replay and negative controls of RE-009-i3923-address-difference-115."""
import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-008-alt-state-decoders'))
import byte_progress  # noqa: E402
import census  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-009-i3923-address-difference-115'
START, SIZE = 0x2383DB0, 1446


class AddressDifference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        census.HERE = PACKET
        cls.doc = census.verify()
        cls.t = census.Target()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-address-difference-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/.gitignore', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base_stub/Cargo.toml', 'harness/base_stub/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/main_stub/Cargo.toml', 'harness/main_stub/src/main.rs', 'plan.json', 'replay.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_window(self):
        (w,) = self.doc['windows']
        self.assertEqual((w['start'], w['end'] - w['start']), (START, SIZE))

    def test_moved_extent_is_rejected(self):
        (w,) = self.doc['windows']
        body = (PACKET / 'bodies.bin').read_bytes()
        for off in (-1, 1):
            r = byte_progress.compare(body, self.t.read(START + off, SIZE), w['relocations'])
            self.assertFalse(r['relocation_qualified'], off)

    def test_callers(self):
        for site in (0x28ACC4D, 0x28AD68D):
            self.assertEqual(self.t.read(site, 1), b'\xe8')
            self.assertEqual(site + 5 + struct.unpack('<i', self.t.read(site + 1, 4))[0], START)


if __name__ == '__main__':
    unittest.main()
