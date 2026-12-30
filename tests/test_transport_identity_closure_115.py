"""The committed measurement of the identity bar of transport (issue #3911): tables, totals and what each point says."""
import collections
import copy
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

ITEMS = ROOT / 'research/work-items'
PACKET = ITEMS / 'RE-012-i3911-transport-identity-closure'
PARKER = '0x64c6ef8'


def table(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def problems(functions, destinations, measure):
    """Where the tables and the summary disagree, or a row contradicts a point that is called met."""
    out, last = [], 0
    for r in functions:
        start, size = int(r['start'], 16), int(r['bytes'])
        if start < last:
            out.append('order or overlap ' + r['start'])
        last = start + size
        if r['code'] != 'raw-equal':
            out.append('code ' + r['start'])
        if r['unwind'] in ('', 'open') or len(r['record']) != 16:
            out.append('unwind ' + r['start'])
        if r['recorded'] != r['fields']:
            out.append('operand without a record ' + r['start'])
    if (measure['functions'], measure['bytes']) != (len(functions), sum(int(r['bytes']) for r in functions)):
        out.append('totals')
    leaving = sum(int(r['fields']) for r in functions)
    if not leaving == measure['operands that leave their function'] == sum(int(r['fields']) for r in destinations) == sum(
            measure['support_of_these_operands'].values()):
        out.append('operands')
    for r in destinations:
        if r['kind'] == 'function' and r['compare'] not in ('raw-equal', 'equal outside fields'):
            out.append('function ' + r['address'])
        if r['kind'] in ('.rodata', '.data.rel.ro', '.data') and r['compare'] != 'equal' and r['address'] != PARKER:
            out.append('data ' + r['address'])
        if r['kind'] not in ('function', 'import', '.bss', '.rodata', '.data.rel.ro', '.data'):
            out.append('kind ' + r['address'])
    if collections.Counter(r['kind'] for r in destinations)['function'] != sum(
            n for k, n in measure['destinations'].items() if k.startswith('function')):
        out.append('destinations')
    out += ['point ' + p for p, r in measure['points'].items() if r['passes'] == bool(r['open'])]
    out += ['point %d fails' % p for p in range(1, 8) if not measure['points'][str(p)]['passes']]
    return out


class TransportIdentityClosure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions, cls.destinations = table(PACKET / 'functions.tsv'), table(PACKET / 'destinations.tsv')
        cls.measure = json.loads((PACKET / 'measure.json').read_text())

    def test_manifest(self):
        listed = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in listed:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {p.name for p in PACKET.iterdir() if p.is_file()}
        self.assertEqual({name for _, name in listed}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-identity-closure/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'builds.tsv', 'closure.py', 'controls.py', 'destinations.tsv', 'functions.tsv', 'locations.tsv', 'measure.json', 'offline.log', 'placements.tsv', 'predictions.tsv', 'rows.json', 'sources.py', 'statics.tsv'])

    def test_tables_agree(self):
        self.assertEqual(problems(self.functions, self.destinations, self.measure), [])
        self.assertEqual([r['address'] for r in self.destinations if r['compare'].startswith('pointers only')], [PARKER])

    def test_corruption_is_noticed(self):
        for i, change in ((0, {'code': 'equal outside fields'}), (3, {'unwind': 'open'}), (5, {'bytes': '1'}), (7, {'recorded': '0'})):
            bad = copy.deepcopy(self.functions)
            bad[i].update(change)
            self.assertTrue(problems(bad, self.destinations, self.measure), change)
        self.assertTrue(problems(self.functions[1:], self.destinations, self.measure))
        for kind, change in (('function', {'compare': 'none'}), ('.rodata', {'compare': 'none'}), ('import', {'kind': 'inside a function'})):
            bad = copy.deepcopy(self.destinations)
            next(r for r in bad if r['kind'] == kind).update(change)
            self.assertTrue(problems(self.functions, bad, self.measure), change)
        bad = copy.deepcopy(self.measure)
        bad['points']['4']['open'] = {'function without a window': ['0x1']}
        self.assertTrue(problems(self.functions, self.destinations, bad))

    def test_sources(self):
        predictions, statics = table(PACKET / 'predictions.tsv'), table(PACKET / 'statics.tsv')
        self.assertEqual((len(predictions), [r for r in predictions if r['reason'] == 'open']), (46, []))
        self.assertEqual([r for r in statics if r['compared'] != 'raw-equal'], [])
        self.assertEqual((len(statics), len({r['static'] for r in statics})), (44, 7))

    def test_reused_rows_have_their_own_bodies(self):
        registry = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        windows = json.loads((PACKET / 'rows.json').read_text())['windows']
        self.assertEqual([w['start'] for w in windows], ['0x26a4020', '0x26a40c0', '0x26a4140'])
        for w in windows:
            body = (ROOT / w['path']).read_bytes()[w['offset']:w['offset'] + w['raw_equal_bytes']]
            self.assertEqual(hashlib.sha256(body).hexdigest(), w['body_sha256'])
            row = registry[int(w['start'], 16)]
            self.assertEqual((row['source']['path'], row['source']['body_sha256'], row['target_body_sha256']), (w['path'], w['body_sha256'], w['body_sha256']))

    def test_all_seven_points_pass(self):
        """All seven points pass; limits (provisional list, 3 flag builds, 0x5649680, read positions) remain documented."""
        points, text = self.measure['points'], (PACKET / 'README.md').read_text()
        self.assertEqual([p for p, r in points.items() if not r['passes']], [])
        self.assertEqual(points['5']['open'], {})
        self.assertIn('## Result: all seven points are met', text)
        for n in ('0 probe-only panic Locations', '0 stand-in static operands', '0x64f01c0', '0x5649680',
                  'RE-006-node115-transport-4of4-dec24-source-positions',
                  'RE-012-i3911-transport-block-in-place-locations',
                  'RE-006-node115-transport-4of4-dec24-build-mode-cell',
                  'RE-012-i3911-transport-statics-others'):
            self.assertIn(n, text)

    def test_unusual_builds_are_named_in_the_rows(self):
        registry = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        builds = [(int(a, 16), r) for r in table(PACKET / 'builds.tsv') for a in r['windows'].split()]
        self.assertEqual(len(builds), 3)
        self.assertEqual({r['kind'] for _, r in builds}, {'flag'})
        for start, r in builds:
            for word in r['flags'].split() + ([] if r['kind'] == 'flag' else [r['kind']]):
                self.assertIn(word, registry[start]['label'], hex(start))
                self.assertIn(word, registry[start]['source_kind'], hex(start))

    def test_quotes_are_in_the_packets(self):
        for r in table(PACKET / 'builds.tsv') + table(PACKET / 'placements.tsv'):
            self.assertTrue(r['quote'], r['packet'])
            self.assertIn(r['quote'], ' '.join((ITEMS / r['packet'] / r['file']).read_text().split()))

    def test_locations(self):
        rows = table(PACKET / 'locations.tsv')
        probed = [r for r in rows if r['compiled'] == 'probe only']
        self.assertEqual((len(rows), len(probed)), (137, 0))
        self.assertEqual(collections.Counter(r['compiled'] for r in rows)['emitted by matched source laid out at the position of #115'], 53)

    def test_functions_are_those_of_the_binary_list(self):
        """A function may leave the list by a reviewed owner move; none may join it unmeasured."""
        listed = {r['start']: r for r in table(ITEMS / 'RE-012-i3911-transport-binary-inventory/transport.tsv')}
        mine = {r['start']: r for r in self.functions}
        self.assertLessEqual({s for s, r in listed.items() if r['counted'] == 'yes'}, set(mine))
        for start, r in mine.items():
            self.assertEqual(listed[start]['bytes'], r['bytes'], start)

    def test_readme_gives_the_measured_numbers(self):
        text = (PACKET / 'README.md').read_text()
        support = self.measure['support_of_these_operands']
        for n in (self.measure['functions'], self.measure['bytes'], self.measure['operands that leave their function'],
                  self.measure['fields with a compiled relocation record'], support['read, nothing else'], support['placed blind'],
                  support['placed without reading, says its packet'],
                  sum(n for k, n in support.items() if k.startswith('read')), self.measure['of these without its type']):
            self.assertIn(f'{n:,}', text)


if __name__ == '__main__':
    unittest.main()
