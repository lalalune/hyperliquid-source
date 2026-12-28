"""Replay and checks for RE-002-i3929-p12-aqav2-record-rmp (no build)."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3929-p12-aqav2-record-rmp'


def load():
    spec = importlib.util.spec_from_file_location('p12_aqav2_record', PACKET / 'record.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Aqav2RecordRmp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = cls.mod.verify()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (5, 5109, 4814))

    def test_two_compiled_bodies(self):
        self.assertEqual(len({w['body_sha256'] for w in self.doc['windows']}), 2)
        self.assertEqual(len((PACKET / 'bodies.bin').read_bytes()), 1043 + 990)

    def test_copies_call_their_own_address_writer(self):
        calls = {w['start']: [c['target'] for c in w['callees'] if 'FixedBytes' in c['symbol']] for w in self.doc['windows']}
        self.assertEqual(set(calls[0x2928fd0]), {'0x298c770'})
        self.assertEqual(set(calls[0x3c45ec0]), {'0x3d3f4f0'})
        self.assertEqual(set(calls[0x5a2aa20]), {'0x4e2e020'})

    def test_keys(self):
        for w in self.doc['windows']:
            if w['kind'] == 'info':
                self.assertEqual(w['literals'], ['erc', 'ie', 'ts'])
                self.assertIsNone(w['dependency'])
            else:
                self.assertEqual(w['dependency'], 'vendored-crates')

    def test_each_window_is_credited_once(self):
        rows = self.mod.C.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, ['node115-p12-aqav2-rmp-%x' % w['start']])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-p12-aqav2-record-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'census.json', 'offline.log', 'plan.json', 'record.py', 'src/main.rs'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
