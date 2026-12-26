"""Replay and checks for RE-002-i3929-p12-aqav2-record-json (no build)."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3929-p12-aqav2-record-json'


def load():
    spec = importlib.util.spec_from_file_location('p12_aqav2_record', PACKET / 'record.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Aqav2RecordJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = cls.mod.verify()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (6, 3906, 3432))

    def test_two_compiled_bodies(self):
        self.assertEqual(len({w['body_sha256'] for w in self.doc['windows']}), 2)
        self.assertEqual(len((PACKET / 'bodies.bin').read_bytes()), 968 + 334)

    def test_copies_call_their_own_key_writer(self):
        calls = {w['start']: {c['target'] for c in w['callees'] if 'serialize_key' in c['symbol']} for w in self.doc['windows']}
        self.assertEqual(calls[0x2928940], {'0x26077c0'})
        self.assertEqual(calls[0x3c462e0], {'0x4713ba0'})
        self.assertEqual(calls[0x5a2ae40], {'0x510d230'})

    def test_keys(self):
        for w in self.doc['windows']:
            self.assertIsNone(w['dependency'])
            want = ['erc', 'ie', 'tea', 'tes', 'trs', 'ts'] if w['kind'] == 'info' else ['a', 'i', 'r', 's']
            self.assertEqual(w['literals'], want)

    def test_each_window_is_credited_once(self):
        rows = self.mod.C.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, ['node115-p12-aqav2-json-%x' % w['start']])

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {'Cargo.toml', 'Cargo.lock', 'src/main.rs', 'prims/Cargo.toml', 'prims/src/lib.rs', 'record.py', 'plan.json', 'bodies.bin', 'census.json', 'offline.log', 'README.md'})
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
