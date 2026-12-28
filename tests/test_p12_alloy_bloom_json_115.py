"""Replay and checks for RE-002-i3929-p12-alloy-bloom-json (no build)."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3929-p12-alloy-bloom-json'


def load():
    spec = importlib.util.spec_from_file_location('p12_bloom_record', PACKET / 'record.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AlloyBloomJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = cls.mod.verify()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (8, 3168, 2954))

    def test_two_compiled_bodies(self):
        self.assertEqual(len({w['body_sha256'] for w in self.doc['windows']}), 2)
        self.assertEqual(len((PACKET / 'bodies.bin').read_bytes()), 328 + 464)

    def test_upstream_and_encoder_callee(self):
        enc = {0x298c1c0: '0x2a31790', 0x298aa60: '0x2a31790', 0x3d3fb40: '0x47358a0', 0x3d40e80: '0x47358a0'}
        for w in self.doc['windows']:
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(w['end'] - w['start'], 328 if w['kind'] == 'bloom' else 464)
            calls = {c['target'] for c in w['callees'] if 'encode_ssse3' in c['symbol']}
            if w['start'] in enc:
                self.assertEqual(calls, {enc[w['start']]})

    def test_each_window_is_credited_once(self):
        rows = self.mod.C.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, ['node115-p12-bloom-json-%x' % w['start']])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-p12-alloy-bloom-json/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'census.json', 'offline.log', 'plan.json', 'prims/Cargo.toml', 'prims/src/lib.rs', 'record.py', 'src/main.rs'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
