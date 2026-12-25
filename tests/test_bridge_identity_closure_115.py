"""The committed measurement of the identity bar of bridge (issue #3917): the tables, the totals and the open points agree."""
import copy
import csv
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / 'research/work-items'
PACKET = ITEMS / 'RE-011-i3917-bridge-identity-closure'


def table(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def problems(functions, destinations, measure):
    """Where a table and the summary disagree: every defect in a table must be in the open list of its point, and the reverse."""
    out, last = [], 0
    for r in functions:
        start, size = int(r['start'], 16), int(r['bytes'])
        if start < last:
            out.append('order or overlap ' + r['start'])
        last = start + size
        if r['fields'] != r['recorded']:
            out.append('operand without a record ' + r['start'])
    if (measure['functions'], measure['bytes']) != (len(functions), sum(int(r['bytes']) for r in functions)):
        out.append('totals')
    if not sum(int(r['fields'] or 0) for r in functions) == measure['operands that leave their function'] == sum(
            int(r['fields']) for r in destinations) == sum(measure['support_of_these_operands'].values()):
        out.append('operands')

    def listed(point):
        return {a for found in measure['points'][point]['open'].values() for a in found}

    data = ('.rodata', '.data.rel.ro', '.data')
    seen = {'1': {r['start'] for r in functions if not r['window']},
            '2': {r['start'] for r in functions if r['code'] != 'raw-equal' or r['setting'].startswith('an edited library source')},
            '4': {r['address'] for r in destinations if r['kind'] == 'function' and r['compare'] == 'none'},
            '5': {r['address'] for r in destinations if r['kind'] in data and r['compare'] != 'equal'} | set(measure['panic_locations_first_party']),
            '6': {r['start'] for r in functions if r['unwind'] == 'open'}}
    out += ['point ' + p for p, found in seen.items() if found != listed(p)]
    out += ['verdict of point ' + p for p, r in measure['points'].items() if r['passes'] == bool(r['open'])]
    return out


class BridgeIdentityClosure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions, cls.destinations = table(PACKET / 'functions.tsv'), table(PACKET / 'destinations.tsv')
        cls.measure = json.loads((PACKET / 'measure.json').read_text())

    def test_manifest(self):
        listed = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in listed:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual({name for _, name in listed}, {p.name for p in PACKET.iterdir() if p.is_file()} - {'MANIFEST.sha256'})

    def test_tables_agree(self):
        self.assertEqual(problems(self.functions, self.destinations, self.measure), [])

    def test_corruption_is_noticed(self):
        for i, change in ((0, {'code': 'equal outside fields'}), (3, {'unwind': 'open'}), (5, {'bytes': '1'}), (7, {'recorded': '0'}), (9, {'window': ''})):
            bad = copy.deepcopy(self.functions)
            bad[i].update(change)
            self.assertTrue(problems(bad, self.destinations, self.measure), change)
        self.assertTrue(problems(self.functions[1:], self.destinations, self.measure))
        for kind in ('function', '.rodata'):
            bad = copy.deepcopy(self.destinations)
            next(r for r in bad if r['kind'] == kind and r['compare'] != 'none')['compare'] = 'none'
            self.assertTrue(problems(self.functions, bad, self.measure), kind)
        for point in self.measure['points']:
            bad = copy.deepcopy(self.measure)
            bad['points'][point]['passes'] = not bad['points'][point]['passes']
            self.assertTrue(problems(self.functions, self.destinations, bad), point)

    def test_functions_are_those_of_the_binary_list(self):
        """A function may leave the list by a reviewed owner move; none may join it unmeasured."""
        listed = {r['start']: r for r in table(ITEMS / 'RE-011-i3917-bridge-binary-inventory/inventory.tsv')}
        counted = {s for s, r in listed.items() if r['decision'] == 'bridge' or r['decision'] == 'undecided' and r['owner_on_main'] == 'bridge'}
        mine = {r['start']: r for r in self.functions}
        self.assertLessEqual(counted, set(mine))
        for start, r in mine.items():
            self.assertEqual(listed[start]['bytes'], r['bytes'], start)

    def test_readme_gives_the_measured_numbers(self):
        text, m = (PACKET / 'README.md').read_text(), self.measure
        support = m['support_of_these_operands']
        for n in (m['functions'], m['bytes'], m['raw_equal'], m['equal_outside_fields'], m['operands that leave their function'], support['read'],
                  support['predicted'], support['placed by an older packet, not classified'], m['jump tables']):
            self.assertIn(f'{n:,}', text)
        self.assertIn('%d functions use a body from a build' % sum(m['windows_that_need_a_setting'].values()), text)
        self.assertEqual(sum(m['windows_that_need_a_setting'].values()), sum(1 for r in self.functions if r['setting']))
        for point in m['points'].values():
            for why, found in point['open'].items():
                for address in found if not why.startswith('first-party panic Location') else ():
                    self.assertIn(address, text)


if __name__ == '__main__':
    unittest.main()
