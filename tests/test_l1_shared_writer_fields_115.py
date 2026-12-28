"""RE-001 #3914. Keep field content separate from code and placeholder helper matches."""
from collections import Counter
import csv
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-i3914-writer-fields-115'


def rows(name):
    with (PACKET/name).open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


class WriterFields(unittest.TestCase):
    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_node_and_negative_tracker(self):
        output = subprocess.check_output([sys.executable, '-B', str(PACKET/'verify.py')], cwd=ROOT)
        self.assertEqual(output, (PACKET/'offline.log').read_bytes())

    def test_data_and_locations(self):
        fields = rows('fields.tsv')
        self.assertEqual(len(fields), 574)
        self.assertEqual(len({r['start'] for r in fields}), 98)
        self.assertEqual(len({(r['start'], r['field']) for r in fields}), len(fields))
        self.assertEqual(sum(r['prior'].startswith('not recorded') for r in fields), 568)
        self.assertEqual(sum(r['current'] == r'\n' for r in fields), 30)
        self.assertEqual(Counter((r['baseline'], r['current']) for r in fields
                                 if r['baseline'] != r['current']),
                         {('2034:9', '2022:9'): 97, ('2044:9', '2032:9'): 93, ('662:42', '664:42'): 52})
        self.assertEqual([r['current'] for r in fields if r['start'] == '0x289c450'][:2], ['vks', 'hvs'])

    def test_placeholder_calls(self):
        calls = rows('calls.tsv')
        self.assertEqual(Counter(r['result'] for r in calls), {'match': 803, 'extent': 254, 'import': 93})
        self.assertEqual({r['destination'] for r in calls if 'k3_serialize_field' in r['role']
                          and r['result'] == 'extent'}, {'0x282cb30', '0x293aa60', '0x4e0aad0', '0x4e0ab50'})
