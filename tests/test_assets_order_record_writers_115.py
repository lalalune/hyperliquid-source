"""Replay and negative controls for RE-004-node115-order-record-writers."""
import hashlib
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-order-record-writers'


def checker():
    spec = importlib.util.spec_from_file_location('order_record_writers', PACKET / 'writers.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.C


class OrderRecordWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = checker()
        cls.mod.HERE = PACKET
        cls.doc = cls.mod.verify()      # bytes, extents, digests and one flipped byte per window
        cls.target = cls.mod.Target()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total']), (19, 10697))

    def field(self, at):
        return at + 4 + struct.unpack('<i', self.target.read(at, 4))[0]

    def test_variant_keys_and_writers(self):
        start = 0x23fb1d0
        code = self.target.read(start, 225)
        self.assertEqual(code[0x12:0x15], bytes.fromhex('833e02'))      # cmp dword [rsi], 2
        loads = [i for i in range(len(code) - 7) if code[i:i + 3] == bytes.fromhex('488d35')]
        self.assertEqual([self.target.read(self.field(start + i + 3), 1) for i in loads], [b's', b't'])
        calls = [self.field(start + i + 1) for i in range(len(code) - 5) if code[i] == 0xe8]
        self.assertEqual([c for c in calls if c in (0x2402ed0, 0x2d387e0)], [0x2402ed0, 0x2d387e0])

    def test_each_window_is_credited_once(self):
        rows = self.mod.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, [f"node115-re004-orderwr-{w['start']:x}"])

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'writers.py'})
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
