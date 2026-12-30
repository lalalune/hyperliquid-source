import csv
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-001-node115-foundation-binary-inventory'
TARGET = ROOT / 'artifacts/node/115/hl-node'


def table(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


class FoundationBinaryInventory115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'features.py', 'inventory.py', 'inventory.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'offline.log', 'open.tsv', 'scan.py', 'spec.py', 'summary.json', 'unwind.tsv'])
        listed = set()
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            listed.add(name)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {'MANIFEST.sha256'})

    def test_every_candidate_has_a_decision(self):
        rows = table('inventory.tsv')
        self.assertEqual(len({r['start'] for r in rows}), len(rows))
        self.assertLessEqual({r['decision'].split(':')[0] for r in rows}, {'foundation', 'other', 'library', 'undecided'})
        self.assertTrue(all(r['evidence'] and (r['layer'] in ('binary', 'twin', 'main')) == (r['decision'] == 'foundation') for r in rows))
        owned = [r for r in rows if r['decision'] == 'foundation']
        total = json.loads((PKT / 'summary.json').read_text())['owned']
        self.assertEqual(total, {'functions': len(owned), 'bytes': sum(int(r['bytes']) for r in owned)})
        self.assertEqual({r['start'] for r in table('unwind.tsv')}, {r['start'] for r in owned})

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, 'node #115 binary not present')
    def test_check_against_binary(self):
        p = subprocess.run([sys.executable, '-B', str(PKT / 'inventory.py'), '--check'], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-2000:] + p.stderr[-2000:])
        self.assertEqual(p.stdout.count('control: '), 6)


if __name__ == '__main__':
    unittest.main()
