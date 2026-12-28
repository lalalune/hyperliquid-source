"""Replay and checks for RE-011-i3929-p12-legacy-tx-json (no build)."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3929-p12-legacy-tx-json'


def load():
    spec = importlib.util.spec_from_file_location('p12_legacy_record', PACKET / 'record.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LegacyTxJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = cls.mod.verify()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (1, 314, 258))
        self.assertEqual(len((PACKET / 'bodies.bin').read_bytes()), 314)

    def test_keys_and_callees(self):
        w, = self.doc['windows']
        self.assertEqual(w['dependency'], 'vendored-crates')
        self.assertEqual(w['literals'], ['chainId', 'gas', 'gasPrice', 'input', 'nonce', 'to', 'value'])
        self.assertEqual([c['target'] for c in w['callees']],
                         ['0x250e570', '0x250e2a0', '0x250e8f0', '0x250e2a0', '0x250ebe0', '0x25b3530', '0x25a2fc0'])

    def test_each_window_is_credited_once(self):
        rows = self.mod.C.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, ['node115-p12-legacy-tx-json-%x' % w['start']])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3929-p12-legacy-tx-json/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'offline.log', 'plan.json', 'record.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
