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
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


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

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_derived_context_and_pretty_streams(self):
        for name in ('context', 'streams', 'oracle'):
            with self.subTest(name=name):
                out = subprocess.check_output([sys.executable, '-B', str(PACKET/(name+'.py'))], cwd=ROOT)
                self.assertEqual(out, (PACKET/(name+'.log')).read_bytes())

    def test_nested_nonce_key(self):
        linked = {(r['caller'], int(r['offset'])): r for r in rows('context.tsv')}
        for context, field, writer in [('0x276a740', '0x282cb30', '0x25ac7f0'),
                                       ('0x4d92d00', '0x4e0aad0', '0x5089650')]:
            self.assertEqual(linked[context, 563]['destination'], field)
            self.assertEqual(linked[field, 11]['source'], '"system_nonce"')
            self.assertEqual(linked[field, 21]['destination'], writer)

    def test_tt_fields_and_helpers(self):
        root = [r for r in rows('oracle.tsv') if r['caller'] == '0x46b4230']
        self.assertEqual(len(root), 26)
        self.assertEqual([r['source'] for r in root if len(r['source']) == 3],
                         ['"m"', '"n"', '"r"', '"k"', '"c"'])
        calls = [r['destination'] for r in root if r['source'].startswith('_')]
        self.assertEqual((len(calls), len(set(calls))), (18, 10))
        self.assertEqual(calls.count('0x4651d20'), 2)
        self.assertEqual(calls.count('0x43bd910'), 7)

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_unit_key_map_writers(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'maps.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'maps.log').read_bytes())

    def test_nested_value_state_routes(self):
        paths = rows('map-paths.tsv')
        self.assertEqual(Counter(r['verdict'] for r in paths), {'match': 6, 'extent': 12})
        matches = {(r['start'], r['mode']): r['addresses'].split()[-1] for r in paths if r['verdict'] == 'match'}
        for a, direct, buffered in [('0x536d0f0', '0x5366d20', '0x53669c0'),
                                    ('0x536deb0', '0x5366180', '0x5368ac0'),
                                    ('0x536f000', '0x53685f0', '0x53697e0')]:
            self.assertEqual((matches[a, 'direct'], matches[a, 'buffered']), (direct, buffered))
        fields = rows('maps.tsv')
        self.assertEqual(len({(r['start'], r['offset']) for r in fields}), 122)
        self.assertEqual(len({r['start'] for r in fields}), 40)
        edges = rows('map-edges.tsv')
        self.assertEqual(Counter(r['verdict'] for r in edges), {'match': 125, 'extent': 161, 'body': 2})
        self.assertEqual({r['destination']: len(r['differences'].split(',')) for r in edges
                          if r['verdict'] == 'body'}, {'0x22158f0': 174, '0x22583b0': 174})
        headers = [r for r in edges if r['role'].endswith(('write_map_len', 'write_array_len'))]
        self.assertEqual(len(headers), 93)
        self.assertEqual({(r['node'], r['verdict']) for r in headers}, {('713', 'match'), ('735', 'match')})

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_quorum_writers(self):
        output = subprocess.check_output([sys.executable, '-B', str(PACKET/'quorum.py')], cwd=ROOT)
        self.assertEqual(output, (PACKET/'quorum.log').read_bytes())
        outer = [r for r in rows('quorum.tsv') if r['role'] != 'inner']
        self.assertEqual(Counter(r['role'] for r in outer),
                         {'action': 3, 'unit': 3, 'digest': 4, 'destination': 3, 'user': 3})
        self.assertEqual([sum(int(r[k]) for r in outer) for k in ('size', 'fixed', 'data', 'calls')],
                         [16311, 14927, 61, 285])
        calls = rows('quorum-edges.tsv')
        self.assertEqual(Counter(r['verdict'] for r in calls),
                         {'match': 396, 'extent': 105, 'body': 4, 'padding': 3, 'import': 36})
        self.assertEqual({(r['offset'], r['differences']) for r in calls if r['verdict'] == 'body'},
                         {('423', '95')})

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_quorum_payload_swap(self):
        import json
        import lzma
        import runpy
        q = runpy.run_path(str(PACKET/'quorum.py'))
        t, nd = q['uc'].load_target(), q['R']['N'].Node(q['R']['E'].Image())
        doc = json.loads(lzma.decompress(q['ARCHIVE'].read_bytes()))
        entries = {}
        for tag in ('lib14', 'qf3'):
            g = doc[tag]
            for a, key, f, _, data in q['V']['check_group'](g['parent'], nd, t, tag, q['SCOPE'][tag]):
                entries[a] = tag, g, key, f, data
        for a, b in zip(q['USER'], q['DEST'], strict=True):
            u, v = q['USER'][a], q['DEST'][b]
            self.assertEqual(entries[a][2], entries[b][2])
            crossed = {**entries, u: entries[v], v: entries[u]}
            for addr in (a, b):
                with self.assertRaisesRegex(ValueError, 'payload labels'):
                    q['link'](t, nd, addr, crossed)

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_tracker_row_paths(self):
        import runpy
        output = subprocess.check_output([sys.executable, '-B', str(PACKET/'rows.py')], cwd=ROOT)
        self.assertEqual(output, (PACKET/'rows.log').read_bytes())
        q = runpy.run_path(str(PACKET/'rows.py'))
        t = q['uc'].load_target()
        traces = rows('rows-paths.tsv')
        self.assertEqual(len({r['inner'] for r in traces}), 25)
        for n, m in ((0x28a7a80, 0x28a8ea0), (0x5370490, 0x5370950)):
            a, b = [next(r for r in traces if int(r['start'], 16) == addr) for addr in (n, m)]
            self.assertEqual((a['bytes'], b['bytes']), ('585', '585'))
            self.assertEqual({a['inner_bytes'], b['inner_bytes']}, {'664', '710'})
            self.assertNotEqual(a['collector'], b['collector'])
            first = int(a['outer_field'])
            self.assertEqual(q['route'](t, n, [first])[-1], int(a['collector'], 16))
            with self.assertRaisesRegex(ValueError, 'direct edge'):
                q['route'](t, n, [first+1])

    def test_tracker_row_overlap_and_control(self):
        writers = rows('rows.tsv')
        self.assertEqual(len({r['start'] for r in writers}), 53)
        old = {r['start'] for r in rows('maps.tsv')}
        self.assertEqual(old & {r['start'] for r in writers},
                         {r['start'] for r in writers if r['not_recorded'] == '0'})
        self.assertEqual(sum(int(r['not_recorded']) for r in writers), 111)
        edges = rows('rows-edges.tsv')
        self.assertEqual(len({(r['start'], r['offset']) for r in edges}), 431)
        self.assertEqual({(r['destination'], r['result'], r['differences']) for r in edges
                          if r['compiled'] == r['node'] == '417'},
                         {('0x25e85a0', 'body', '296,300,301'), ('0x4e380c0', 'match', '')})

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_block_context_replay_and_distinct_time_calls(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'checkpoint.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'checkpoint.log').read_bytes())
        records = rows('checkpoint.tsv')
        writers = [r for r in records if r['role'] == 'owned']
        self.assertEqual(len(writers), 4)
        self.assertEqual([sum(int(r[k]) for r in writers) for k in
                          ('compiled', 'raw', 'fixed', 'data', 'calls')], [3971, 3439, 3387, 54, 92])
        self.assertEqual(len({r['start'] for r in records if r['verdict'] == 'match'}), 52)
        self.assertEqual(len({r['start'] for r in records if r['verdict'] == 'extent'}), 19)
        fields = rows('checkpoint-fields.tsv')
        for caller, target in [('0x276a2d0', '0x282f170'), ('0x421d2c0', '0x4309920')]:
            self.assertEqual([r['destination'] for r in fields
                              if r['caller'] == caller and r['offset'] in ('765', '805')], [target, target])

    def test_block_context_key_order(self):
        import json
        import lzma
        import runpy
        x = runpy.run_path(str(PACKET/'checkpoint.py'))
        with lzma.open(x['ARCHIVE']) as f:
            doc = json.load(f)
        for tag, g in doc.items():
            x['schema'](g, tag)
            keys = [d for _, _, _, d in g['functions']['0']['rel'] if d[0] == 'bytes']
            keys[0][1], keys[1][1] = keys[1][1], keys[0][1]
            with self.assertRaisesRegex(ValueError, 'wire order'):
                x['schema'](g, tag)

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_block_context_nonce_control(self):
        import json
        import lzma
        import runpy
        x = runpy.run_path(str(PACKET/'checkpoint.py'))
        with lzma.open(x['ARCHIVE']) as f:
            doc = json.load(f)
        with lzma.open(x['X']['PATH']) as f:
            doc['exchange']['functions']['0'] = json.load(f)['functions']['0']
        with self.assertRaisesRegex(ValueError, 'nonce convention'):
            x['controls'](doc, x['uc'].load_target())
