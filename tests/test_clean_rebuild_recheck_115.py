"""The repaired #115 packet locks still fit `src/node115-latency-ema-projection`."""
import csv
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / 'research/work-items'


def missing(lock, manifest):
    """Dependencies of the crate that its entry in the lock does not name."""
    entry, = [p for p in lock['package'] if p['name'] == manifest['package']['name']]
    named = {d.split()[0] for d in entry.get('dependencies', [])}
    # Both are optional there, and `src/node115-base` turns them on.
    return set(manifest['dependencies']) - named


class CleanRebuildRecheck115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (ITEMS / 'RE-001-node115-clean-rebuild-recheck/results.tsv').open() as file:
            cls.rows = list(csv.DictReader(file, delimiter='\t'))
        cls.shared = tomllib.loads((ROOT / 'src/node115-latency-ema-projection/Cargo.toml').read_text())
        cls.repaired = [r['packet'] for r in cls.rows if r['reason'] == 'stale lock, repaired']

    def lock(self, packet):
        return tomllib.loads((ITEMS / packet / 'Cargo.lock').read_text())

    def test_repaired_locks_fit_the_shared_crate(self):
        self.assertEqual(len(self.repaired), 5)
        for packet in self.repaired:
            self.assertEqual(missing(self.lock(packet), self.shared), set(), packet)

    def test_a_lock_without_the_dependency_is_rejected(self):
        lock = self.lock(self.repaired[0])
        entry, = [p for p in lock['package'] if p['name'] == 'node115-latency-ema-projection']
        entry['dependencies'].remove('node115-checkpoint-clock-text')
        self.assertEqual(missing(lock, self.shared), {'node115-checkpoint-clock-text'})

    def test_every_row_names_a_packet(self):
        self.assertEqual(len({r['packet'] for r in self.rows}), 26)
        for row in self.rows:
            self.assertTrue((ITEMS / row['packet'] / 'README.md').is_file(), row['packet'])
            self.assertIn(row['result'], ('same code', 'two lost', 'not run'))


if __name__ == '__main__':
    unittest.main()
