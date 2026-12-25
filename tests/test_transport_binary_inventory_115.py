"""The transport function list of node #115 that is decided from the binary (issue #3911)."""
import csv
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-i3911-transport-binary-inventory'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def rows(name):
    with (PACKET / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def problems(table, summary, match):
    """What is inconsistent; empty for the committed files."""
    out, last = [], 0
    for r in table:
        a, b = int(r['start'], 16), int(r['end'], 16)
        if a < last or b - a != int(r['bytes']):
            out.append('extent ' + r['start'])
        last = b
        if (r['decision'] == 'transport') != (r['counted'] == 'yes'):
            out.append('decision ' + r['start'])
        if not r['evidence'] or not r['decision']:
            out.append('no evidence ' + r['start'])
        if r['owner'] == 'transport' and not r['dependency'] and r['counted'] != 'yes':
            out.append('left out ' + r['start'])
    counted = [r for r in table if r['counted'] == 'yes']
    if summary['total_function_windows'] != len(counted) or summary['bytes'] != sum(int(r['bytes']) for r in counted):
        out.append('total')
    if summary['raw_equal_bodies'] != sum(r['compare'] == 'raw-equal' for r in counted):
        out.append('raw-equal')
    if {r['start'] for r in match} != {r['start'] for r in counted if r['compare'] != 'raw-equal'}:
        out.append('to_match')
    if [int(r['bytes']) for r in match] != sorted((int(r['bytes']) for r in match), reverse=True):
        out.append('order')
    return out


class TransportBinaryInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table, cls.match = rows('transport.tsv'), rows('to_match.tsv')
        cls.summary = json.loads((PACKET / 'summary.json').read_text())

    def test_files_agree(self):
        self.assertEqual(problems(self.table, self.summary, self.match), [])

    def test_corruption_is_noticed(self):
        first = next(i for i, r in enumerate(self.table) if r['counted'] == 'yes' and r['compare'] == 'raw-equal')
        for change in ({'bytes': '1'}, {'counted': 'no'}, {'compare': 'differs'}, {'evidence': ''}):
            bad = [dict(r) for r in self.table]
            bad[first].update(change)
            self.assertTrue(problems(bad, self.summary, self.match), change)
        self.assertTrue(problems(self.table[:first] + self.table[first + 1:], self.summary, self.match))
        # Drop a row of the list to match; when every body is raw-equal the list is empty, so add one that does not belong there.
        self.assertTrue(problems(self.table, self.summary, self.match[1:] if self.match else [self.table[first]]))

    def test_progress_uses_this_list(self):
        row = json.loads((ROOT / 'research/progress.json').read_text())['components']['transport']
        self.assertEqual(row['total_function_windows'], self.summary['total_function_windows'])
        self.assertLessEqual(row['raw_equal_bodies'] + row['normalized_only_bodies'], row['total_function_windows'])
        self.assertIn('research/work-items/RE-012-i3911-transport-binary-inventory/README.md', row['evidence'])

    def test_functions_the_registry_count_missed(self):
        table = {r['start']: r for r in self.table}
        missed = self.summary['counted_but_not_registered_first_party_here']
        # The registry missed three; RE-001-node115-four-list-owner-moves put them under transport.
        self.assertEqual(missed, [])
        for a in ('0x2b698f0', '0x4783530', '0x480c6f0'):
            self.assertEqual((table[a]['counted'], table[a]['owner'], table[a]['dependency']), ('yes', 'transport', ''), a)
        self.assertIn('net_utils/src/tcp/tcp_stream.rs:45', table['0x2b698f0']['evidence'])
        self.assertIn('AlertConfig', table['0x480c6f0']['evidence'])

    def test_review_lines_are_used(self):
        table = {r['start']: r for r in self.table}
        for r in rows('review.tsv'):
            self.assertIn(r['evidence'], table[r['start']]['evidence'])

    def test_rules_do_not_open_the_registry(self):
        for name in ('rules.py', 'features.py', 'scan.py', 'spec.py'):
            self.assertNotIn('byte-windows', (PACKET / name).read_text())

    @unittest.skipUnless(TARGET.is_file(), 'node #115 is not in this checkout')
    def test_body_of_the_three_byte_function(self):
        data = TARGET.read_bytes()
        if hashlib.sha256(data).hexdigest() != SHA:
            self.skipTest('node #115 is not materialized')
        sys.path.insert(0, str(ROOT / 'tools'))
        spec = importlib.util.spec_from_file_location('fde_extents_115', ROOT / 'tools/fde_extents.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        extents = {r['start']: r['end'] for r in module.fde_extents(data)[1]}
        for r in self.table:
            self.assertEqual(extents[int(r['start'], 16)], int(r['end'], 16), r['start'])
        at = 0x4783530 - 0x1000
        self.assertEqual(data[at:at + 3], bytes.fromhex('31c0c3'))


if __name__ == '__main__':
    unittest.main()
