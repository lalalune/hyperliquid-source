"""Replay and negative controls of RE-009-node115-abci-signer-lists."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-008-alt-state-decoders'))
import byte_progress  # noqa: E402
import census  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-009-node115-abci-signer-lists'


class SignerLists(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        census.HERE = PACKET
        cls.doc = census.verify()
        cls.t = census.Target()
        cls.pool = (PACKET / 'bodies.bin').read_bytes()

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'census.json', 'harness/.gitignore', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base_stub/Cargo.toml', 'harness/base_stub/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/main_stub/Cargo.toml', 'harness/main_stub/src/main.rs', 'plan.json', 'replay.py'})
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_windows_are_the_planned_ranges(self):
        plan = json.loads((PACKET / 'plan.json').read_text())
        self.assertEqual({w['start'] for w in self.doc['windows']}, {int(x, 16) for x in plan['targets']})
        self.assertEqual(self.doc['bytes_total'], 4975)

    def test_moved_extent_is_rejected(self):
        for w in self.doc['windows']:
            n = w['end'] - w['start']
            body = self.pool[w['offset']:w['offset'] + n]
            for off in (-1, 1):
                r = byte_progress.compare(body, self.t.read(w['start'] + off, n), w['relocations'])
                self.assertFalse(r['relocation_qualified'], hex(w['start']))

    def test_callers(self):
        """The call sites named in the README reach the three functions."""
        for site, start in ((0x5376CFD, 0x5B75FB0), (0x537773D, 0x5B75FB0), (0x28ADFFA, 0x2352BB0), (0x23E666B, 0x234CE70)):
            self.assertEqual(self.t.read(site, 1), b'\xe8')
            self.assertEqual(site + 5 + struct.unpack('<i', self.t.read(site + 1, 4))[0], start)


if __name__ == '__main__':
    unittest.main()
