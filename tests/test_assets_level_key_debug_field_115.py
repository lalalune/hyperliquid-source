"""Replay and checks for RE-004-node115-level-key-debug-field."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-level-key-debug-field'


def load():
    spec = importlib.util.spec_from_file_location('level_key_debug_field', PACKET / 'fmt.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LevelKeyDebugField(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = cls.mod.verify()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (2, 360, 320))

    def test_one_compiled_body(self):
        self.assertEqual(len({w["body_sha256"] for w in self.doc["windows"]}), 1)
        self.assertEqual(len((PACKET / 'bodies.bin').read_bytes()), 180)

    def test_each_window_is_credited_once(self):
        rows = self.mod.C.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, ['node115-re004-lkdbg-%x' % w['start']])

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'census.json', 'fmt.py', 'offline.log', 'plan.json', 'src/main.rs'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
