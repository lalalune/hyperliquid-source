"""RE-001 #3914. The same instructions can address differently named types."""
import csv
import lzma
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3914-reader-fields-115'


class ReaderFields(unittest.TestCase):
    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_full_replay_and_counterexamples(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'verify.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'replay.log').read_bytes())

    def test_inventory_and_placeholders(self):
        with (PACKET/'results.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len({r['start'] for r in rows}), 183)
        self.assertEqual(len({r['object'] for r in rows}), 79)
        for key, count in [('bytes',397461), ('not_recorded',1565), ('never_compiled',16)]:
            self.assertEqual(sum(int(r[key]) for r in rows), count)
        with lzma.open(PACKET.parent/'RE-001-node115-five-operand-audit/findings.tsv.xz', 'rt') as f:
            old = {r['window'] for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE)
                   if r['component'] == 'l1-shared' and r['class'] == 'never compiled'}
        # The old registry group also included a bridge row and an on-hold type.
        claimed = {r['start'] for r in rows if r['never_compiled'] != '0'}
        inventory = PACKET.parent/'RE-001-node115-l1-shared-binary-inventory/inventory.tsv'
        with inventory.open() as f:
            owners = {r['start']: r['decision'] for r in csv.DictReader(f, delimiter='\t')}
        self.assertEqual({a: owners[a] for a in old - claimed},
                         {'0x292ce10': 'other:bridge', '0x3c4d070': 'undecided'})
        self.assertEqual(claimed, {a for a in old if owners[a] == 'owned'})

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_first_hop_candidates(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'edges.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'edges.log').read_bytes())
        with (PACKET/'edges.tsv').open() as f:
            rows = list(csv.reader(f, delimiter='\t'))[1:]
        self.assertEqual(len(rows), 4600)
        self.assertEqual(sum(r[5] == 'mixed' for r in rows), 72)
        self.assertEqual({r[0] for r in rows if r[2] == 'load'}, {'0x2679b10', '0x38a0fb0'})

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_error_positions_and_cleanup(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'position.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'positions.log').read_bytes())
        with (PACKET/'positions.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len({(r['caller'], r['offset']) for r in rows}), 362)
        self.assertEqual(len({r['caller'] for r in rows}), 61)
        self.assertEqual(sum(r['differing_builds'] != '-' for r in rows), 13)
        for row in rows:
            self.assertEqual(row['matching_builds'],
                             'p05-second' if row['cleanup'] == '0x3f3c090' else 'trading-state')
