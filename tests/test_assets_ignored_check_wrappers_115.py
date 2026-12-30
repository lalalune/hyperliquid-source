"""Replay and checks for RE-004-node115-ignored-check-wrappers."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-ignored-check-wrappers'


def load():
    spec = importlib.util.spec_from_file_location('ignored_check_wrappers', PACKET / 'wrappers.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class IgnoredCheckWrappers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = cls.mod.verify()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (2, 300, 286))

    def test_ok_niche_is_0x1a2(self):
        t = self.mod.C.Target()
        for w in self.doc['windows']:
            self.assertEqual(t.read(w['start'] + 0x25, 6).hex(), '66813c24a201')

    def test_each_window_is_credited_once(self):
        rows = self.mod.C.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, ['node115-re004-ignchk-%x' % w['start']])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-ignored-check-wrappers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'census.json', 'offline.log', 'plan.json', 'src/lib.rs', 'src/tags.rs', 'wrappers.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
