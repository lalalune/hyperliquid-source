import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-vtable-census'


class AbciVtableCensus115(unittest.TestCase):
    def test_manifest(self):
        res = subprocess.run(['sha256sum', '-c', 'MANIFEST.sha256'], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_elf_columns_reproduce(self):
        res = subprocess.run([sys.executable, '-B', str(PACKET / 'census.py'), '--check'], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn('tables 1356 equal', res.stdout)

    def test_counts_match_files(self):
        rows = (PACKET / 'tables.tsv').read_text(encoding='utf-8').splitlines()[1:]
        self.assertEqual(len(rows), 1356)
        self.assertEqual(sum(r.split('\t')[5] == 'yes' for r in rows), 1073)
        targets = [r.split('\t') for r in (PACKET / 'targets.tsv').read_text(encoding='utf-8').splitlines()[1:]]
        self.assertEqual((len(targets), sum(int(r[1]) for r in targets)), (164, 72969))


if __name__ == '__main__':
    unittest.main()
