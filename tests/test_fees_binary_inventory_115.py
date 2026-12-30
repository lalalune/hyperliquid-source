import csv
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-004-node115-fees-binary-inventory'
TARGET = ROOT / 'artifacts/node/115/hl-node'


def table(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


class FeesBinaryInventory115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fees-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'anchors.tsv', 'decisions.tsv', 'features.py', 'fees.tsv', 'fees_inventory.py', 'offline.log', 'rules.py', 'scan.py', 'spec.py', 'summary.json', 'to-match.tsv'])
        listed = set()
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            listed.add(name)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {'MANIFEST.sha256'})

    def test_progress_counts_the_table(self):
        counted = [r for r in table('fees.tsv') if r['counted'] == 'yes']
        total = json.loads((PKT / 'summary.json').read_text())['total_function_windows']['functions']
        row = json.loads((ROOT / 'research/progress.json').read_text())['components']['fees']
        self.assertEqual(len(counted), total)
        self.assertEqual(row['total_function_windows'], total)
        self.assertLessEqual(row['raw_equal_bodies'] + row['normalized_only_bodies'], total)

    def test_every_row_has_evidence(self):
        rows = table('fees.tsv')
        self.assertEqual(len({r['start'] for r in rows}), len(rows))
        self.assertTrue(all(r['decision'] and r['evidence'] for r in rows))
        left = [int(r['bytes']) for r in table('to-match.tsv')]
        self.assertEqual(left, sorted(left, reverse=True))

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, 'node #115 binary not present')
    def test_check_against_binary(self):
        p = subprocess.run([sys.executable, '-B', str(PKT / 'fees_inventory.py'), '--check'], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-2000:] + p.stderr[-2000:])
        self.assertEqual(p.stdout.count('control: '), 5)


if __name__ == '__main__':
    unittest.main()
