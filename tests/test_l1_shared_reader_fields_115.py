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

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_tracker_bodies_and_tls_controls(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'tracker.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'trackers.log').read_bytes())

    def test_tracking_operands(self):
        with (PACKET/'trackers.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        with (PACKET/'results.tsv').open() as f:
            other = {r['start'] for r in csv.DictReader(f, delimiter='\t')}
        addresses = {r['start'] for r in rows}
        self.assertEqual(len(addresses), 33)
        self.assertFalse(addresses & other)
        for column, expected in [('bytes', 144914), ('fixed', 134930), ('unrecorded', 683),
                                 ('methods', 99), ('tls', 12)]:
            self.assertEqual(sum(int(r[column]) for r in rows), expected)
        self.assertEqual({r['start']: int(r['tls']) for r in rows if int(r['tls'])},
                         {'0x180fd00': 2, '0x2f94e10': 2, '0x47e7620': 2, '0x1ed1180': 1, '0x40b9cd0': 5})

    def test_alternate_cleanup_preserves_negative_results(self):
        with (PACKET/'tracker-edges.tsv').open() as f:
            edges = {(r['start'], r['offset']): r for r in csv.DictReader(f, delimiter='\t')}
        with (PACKET/'tracker-io.tsv').open() as f:
            changes = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len(edges), 1694)
        self.assertEqual(len(changes), 49)
        self.assertEqual(sum(r['with_io_user'] == 'match' for r in changes), 19)
        self.assertEqual(sum(r['baseline'] == 'match' for r in changes), 30)
        for row in changes:
            self.assertEqual(row['baseline'], edges[row['start'], row['offset']]['verdict'])
        seq = edges['0x4a92560', '4588']
        self.assertEqual((seq['destination'], seq['verdict']), ('0x47e7620', 'extent'))

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_vote_variants(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'votes.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'votes.log').read_bytes())

    def test_quorum_types_and_unresolved_calls(self):
        with (PACKET/'votes.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        starts = {r['start'] for r in rows}
        self.assertEqual(len(starts), 31)
        for table in ['results.tsv', 'trackers.tsv']:
            with (PACKET/table).open() as f:
                self.assertFalse(starts & {r['start'] for r in csv.DictReader(f, delimiter='\t')})
        for key, value in [('bytes', 89641), ('fixed', 84549), ('data', 439), ('unrecorded', 295)]:
            self.assertEqual(sum(int(r[key]) for r in rows), value)
        with (PACKET/'quorum.tsv').open() as f:
            paths = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len(paths), 20)
        self.assertEqual([(r['start'], r['type']) for r in paths if r['result'] == 'match'],
                         [('0x1b22ea0', 'L1Hash'), ('0x1b57560', 'AbciDigest'),
                          ('0x4a0c190', 'AbciDigest'), ('0x4b00e60', 'L1Hash')])
        self.assertEqual([r['differences'] for r in paths if r['result'] == 'body'], ['164']*4)
        self.assertEqual([r['start'] for r in paths if r['status'] == 'extent'], ['0x31942c0']*4)
        with (PACKET/'vote-edges.tsv').open() as f:
            edges = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len({(r['start'], r['offset']) for r in edges}), 834)
        self.assertEqual(sum(r['verdict'] == 'match' for r in edges), 617)
        self.assertEqual([r['destination'] for r in edges if r['verdict'] == 'unwind'], ['0x46dd7f0']*12)

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_fmt_types_and_frames(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'formats.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'formats.log').read_bytes())

    def test_fmt_wrappers(self):
        with (PACKET/'formats.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        owned = [r for r in rows if r['role'] == 'owned']
        self.assertEqual(len(owned), 15)
        self.assertEqual(len(rows), 21)
        self.assertEqual(sum(int(r['unrecorded']) for r in owned), 109)
        self.assertEqual(sum(int(r['methods']) for r in rows), 59)
        with (PACKET/'format-edges.tsv').open() as f:
            edges = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len(edges), 42)
        self.assertEqual({r['status'] for r in edges}, {'match'})
        for addr, dest in [('0x2787580', '0x2c7c910'), ('0x2786fb0', '0x26a11e0'),
                           ('0x2d498f0', '0x292c620'), ('0x4e05de0', '0x57d1260')]:
            self.assertEqual([r['destination'] for r in edges if r['start'] == addr], [dest]*2)
        self.assertEqual({r['destination'] for r in edges if r['start'] == '0x26a11e0'},
                         {'0x1628bc0', '0x162a760'})

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_value_state_paths(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'values.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'values.log').read_bytes())

    def test_value_state_key_types_and_cleanup(self):
        with (PACKET/'value-paths.tsv').open() as f:
            paths = list(csv.DictReader(f, delimiter='\t'))
        tuples = {r['start']: (r['destination'], r['node']) for r in paths
                  if r['offset'] == '279' and r['status'] == 'match'}
        self.assertEqual(tuples, {'0x1ab4fb0': ('0x1b66020', '3122'), '0x198fa70': ('0x1b10970', '2995'),
                                  '0x333a320': ('0x32b9910', '2995'), '0x4a5f2b0': ('0x4a41290', '3122')})
        self.assertEqual([(r['compiled'], r['node']) for r in paths if r['destination'] == '0x59b2f30'],
                         [('859', '855')]*2)
        with (PACKET/'values.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len({r['start'] for r in rows}), 5)
        self.assertEqual(sum(int(r['unrecorded']) for r in rows if r['build'] == 'wrapped'), 115)
        for table, count in [('normal', 4), ('pointer', 16)]:
            with (PACKET/('value-'+table+'.tsv')).open() as f:
                edges = list(csv.DictReader(f, delimiter='\t'))
            self.assertEqual(len(edges), 265)
            failed = [r for r in edges if r['verdict'] == 'body']
            self.assertEqual(len(failed), count)
            self.assertTrue(all((r['start'] == '0x333a320') == (table == 'normal') for r in failed))

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_hyperliquidity_guards(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'hyper.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'hyper.log').read_bytes())

    def test_guard_defaults_and_pointer_cleanup(self):
        with (PACKET/'guard.tsv').open() as f:
            guards = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len({(r['start'], r['offset']) for r in guards}), 13)
        self.assertEqual(len({r['start'] for r in guards}), 8)
        self.assertEqual({(r['literal'], r['millis'], r['last_bucket'], r['bucket_millis']) for r in guards},
                         {('0x464984', '31536000000', '10512000', '3000')})
        with (PACKET/'hyper.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len({r['start'] for r in rows}), 12)
        self.assertEqual(sum(int(r['unrecorded']) for r in rows), 189)
        with (PACKET/'hyper-edges.tsv').open() as f:
            edges = list(csv.DictReader(f, delimiter='\t'))
        primary = [r for r in edges if r['build'] != 'hpp']
        self.assertEqual(len(primary), 494)
        self.assertEqual(sum(r['verdict'] == 'match' for r in primary), 344)
        failed = [r for r in primary if r['verdict'] == 'body']
        self.assertEqual([r['start'] for r in failed], ['0x3090750']*8)
        alternate = {r['offset']: r for r in edges if r['build'] == 'hpp'}
        for r in failed:
            other = alternate[r['offset']]
            self.assertEqual((other['destination'], other['verdict']), (r['destination'], 'match'))

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_json_digest_paths(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'state.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'state.log').read_bytes())
        with (PACKET/'state.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len(rows), 8)
        self.assertEqual([sum(int(r[k]) for r in rows) for k in ('bytes', 'fixed', 'data', 'methods', 'sites')],
                         [26833, 24637, 142, 22, 222])
        with (PACKET/'state-paths.tsv').open() as f:
            paths = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len(paths), 44)
        for label, shared, helper in [('AbciDigest', '0x2d9b640', '0x1d3c480'),
                                      ('L1Hash', '0x2da32f0', '0x1cdc740')]:
            group = [r['destination'] for r in paths if r['label'] == label]
            self.assertEqual((group.count(shared), group.count(helper)), (2, 2))

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_json_digest_nested_names(self):
        import json
        import runpy
        state = runpy.run_path(str(PACKET/'state.py'))
        nd = state['R']['N'].Node(state['R']['E'].Image())
        t = state['uc'].load_target()
        doc = json.loads(lzma.decompress(state['ARCHIVE'].read_bytes()))
        p = doc['parent']
        for a in state['TRACKERS']:
            f = p['functions'][p['matches'][hex(a)]['key']]
            _, data = state['T']['compare'](nd, t, a, f)
            method, = [d[2][0][1][5] for off, _, _, d in f['fields'] if off == 3314]
            name = method['name']
            method['name'] = 'struct XawSignatureTracker'
            with self.assertRaisesRegex(ValueError, 'fmt literal'):
                state['methods'](nd, t, a, f, data)
            method['name'] = name

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_two_key_readers_and_visitors(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'keys.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'keys.log').read_bytes())
        with (PACKET/'keys.tsv').open() as f:
            keys = [r for r in csv.DictReader(f, delimiter='\t')
                    if r['build'] == 'second' and r['start'] in ('0x1e69700', '0x1ec5fb0')]
        self.assertEqual([sum(int(r[k]) for r in keys) for k in ('bytes', 'fixed', 'data', 'sites')],
                         [7378, 6762, 38, 64])
        with (PACKET/'key-visitors.tsv').open() as f:
            edges = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual(len(edges), 120)
        self.assertEqual(sum(r['verdict'] == 'mixed' for r in edges), 10)

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_crossed_key_visitors(self):
        import json
        import runpy
        k = runpy.run_path(str(PACKET/'keys.py'))
        nd = k['R']['N'].Node(k['R']['E'].Image())
        t = k['uc'].load_target()
        group = json.loads(lzma.decompress(k['ARCHIVE'].read_bytes()))['second']
        for paths in group['paths'].values():
            for path in paths:
                path[1], path[2] = path[2], path[1]
        with self.assertRaisesRegex(ValueError, 'visitor crosses'):
            k['check_paths'](group, nd, t)

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_nested_time_and_action_routes(self):
        out = subprocess.check_output([sys.executable, '-B', str(PACKET/'nested.py')], cwd=ROOT)
        self.assertEqual(out, (PACKET/'nested.log').read_bytes())
        with (PACKET/'nested.tsv').open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        owned = [r for r in rows if r['role'] == 'owned']
        self.assertEqual(len({r['start'] for r in owned}), 5)
        self.assertEqual([sum(int(r[k]) for r in owned) for k in ('bytes', 'fixed', 'data', 'calls', 'sites')],
                         [15155, 13939, 74, 230, 118])
        with (PACKET/'nested-time.tsv').open() as f:
            routes = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual([r['result'] for r in routes if r['destination'] == '0x375a7c0'],
                         ['extent', 'key-literal', 'key-literal', 'match'])
        self.assertEqual({r['destination'] for r in routes
                          if r['build'] == 'signerio' and r['result'] != 'match'}, {'0x3cc5490', '0x37312e0'})

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_nested_equal_code_different_key(self):
        import json
        import runpy
        n = runpy.run_path(str(PACKET/'nested.py'))
        nd = n['R']['N'].Node(n['R']['E'].Image())
        t = n['uc'].load_target()
        doc = json.loads(lzma.decompress(n['ARCHIVE'].read_bytes()))
        g = doc['timewrapio']
        root, = g['parent']['functions'].values()
        g['map_key'] = 'CSigner'
        with self.assertRaisesRegex(ValueError, 'key control'):
            n['trace'](nd, t, 'timewrapio', g, {n['TIME']: root}, [])
        g = doc['signerio']
        root, = g['parent']['functions'].values()
        g['links'][0], g['links'][2] = g['links'][2], g['links'][0]
        with self.assertRaisesRegex(ValueError, 'time route'):
            n['trace'](nd, t, 'signerio', g, {n['TIME']: root}, [])

    @unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'needs node #115')
    def test_nested_frame_padding_is_not_a_match(self):
        import json
        import runpy
        n = runpy.run_path(str(PACKET/'nested.py'))
        t = n['uc'].load_target()
        group = json.loads(lzma.decompress(n['ARCHIVE'].read_bytes()))['keyd']
        _, h = n['callee'](group, 0x3678140, 356)
        self.assertEqual(n['C']['compare'](t, 0x2943460, h), ('match', []))
        with self.assertRaisesRegex(ValueError, 'callee frame'):
            n['C']['compare'](t, 0x4730610, h)
        h['unwind']['cfa'] += '00'
        with self.assertRaisesRegex(ValueError, 'callee frame'):
            n['C']['compare'](t, 0x4730610, h)
