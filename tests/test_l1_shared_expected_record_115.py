"""RE-001 #3914. One typed reader must account for every reference to this Expected method."""
from collections import Counter
import csv
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-i3914-expected-record-115'


def table(name):
    with (PACKET/name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


class ExpectedRecord(unittest.TestCase):
    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_elf_and_negative_controls(self):
        log = subprocess.check_output([sys.executable, '-B', str(PACKET/'verify.py')], cwd=ROOT)
        self.assertEqual(log, (PACKET/'offline.log').read_bytes())

    def test_visitor_bindings(self):
        edges = table('links.tsv')
        visitors = {r['caller'] for r in edges if r['target'] == '0x64747f8'}
        self.assertEqual(len(visitors), 15)
        for va in visitors:
            self.assertCountEqual([r['resolved'] for r in edges if r['caller'] == va],
                                  ['0x64747f8', '0x5c4f380', '0x452a050', '0x44f07a', '0x3046740'])
        self.assertEqual(Counter(r['caller'] for r in edges if r['resolved'] in visitors),
                         {'0x31fe860': 4, '0x347c600': 14})
        self.assertEqual([r['role'] for r in edges if r['caller'] == '0x3c4d070'],
                         ['"struct MultiSigVecData"'])

    def test_reader_conventions(self):
        bodies = table('bodies.tsv')
        self.assertEqual(len(bodies), 47)
        self.assertEqual(len({r['function'] for r in bodies}), len(bodies))
        self.assertTrue(all(r['status'] == 'match' and r['fixed'] == r['fixed_equal'] for r in bodies))
        self.assertEqual(sum(int(r['fixed']) for r in bodies), 24280)
        self.assertEqual([int(r['offset']) for r in table('links.tsv')
                          if r['caller'] == '0x31fe860' and r['resolved'] == '0x32e36c0'],
                         [554, 1516, 2022, 2207])
