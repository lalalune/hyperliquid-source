"""Replay and negative controls for RE-004-node115-token-info-writers."""
import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-token-info-writers'
STRING_FIELD = '::serialize_field::<core::option::Option<alloc::string::String>>'


def checker():
    spec = importlib.util.spec_from_file_location('token_info_writers', PACKET / 'writers.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.C


class TokenInfoWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = checker()
        cls.mod.HERE = PACKET
        cls.doc = cls.mod.verify()      # bytes, extents, digests and one flipped byte per window
        cls.target = cls.mod.Target()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (26, 8529, 7997))

    def rel(self, at, size):
        return at + size + struct.unpack('<i', self.target.read(at + size - 4, 4))[0]

    def test_token_info_writer_calls_the_field_writers(self):
        start = 0x2926b60
        code = self.target.read(start, 1211)
        calls = {self.rel(start + i, 5) for i in range(len(code) - 5) if code[i] == 0xe8}
        self.assertTrue({0x293f270, 0x293eaa0} <= calls)

    def test_full_name_key(self):
        pool = (PACKET / 'bodies.bin').read_bytes()
        rows = [w for w in self.doc['windows'] if w['symbol'].endswith(STRING_FIELD)]
        self.assertEqual(len(rows), 6)
        for w in rows:
            body = pool[w['offset']:w['offset'] + w['end'] - w['start']]
            if b'full_nam' in body:          # key written with immediates
                continue
            code = self.target.read(w['start'], w['end'] - w['start'])
            keys = [self.target.read(self.rel(w['start'] + i, 7), 9) for i in range(len(code) - 7)
                    if code[i] in (0x48, 0x4c) and code[i + 1] == 0x8d and code[i + 2] & 0xc7 == 5]
            self.assertIn(b'full_name', keys, hex(w['start']))

    def test_each_window_is_credited_once(self):
        rows = self.mod.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, [f"node115-re004-tokinfo-{w['start']:x}"])

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
