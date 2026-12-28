"""RE-001 #3914. Cross-check actual clone edges and reject distinct rel32 swaps."""
from contextlib import redirect_stdout
import io
import json
import lzma
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-i3914-vote-quorums'


@unittest.skipUnless((ROOT/'artifacts/node/115/hl-node').exists(), 'requires node #115')
class QuorumPaths(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET/'paths.py'))
        cls.node = cls.v['R']['N'].Node(cls.v['R']['E'].Image())
        cls.target = cls.v['uc'].load_target()

    def setUp(self):
        self.doc = json.loads(lzma.decompress(self.v['ARCHIVE'].read_bytes()))

    def replay(self):
        return self.v['check'](self.doc, self.node, self.target)

    def test_replay(self):
        with redirect_stdout(io.StringIO()) as log:
            tables = self.replay()
        self.assertEqual(log.getvalue(), (PACKET/'paths.log').read_text())
        for name, lines in tables.items():
            self.assertEqual('\n'.join(lines)+'\n', (PACKET/name).read_text())
        self.assertEqual(len(tables['paths-calls.tsv']), 285)

    def test_wrong_deque(self):
        group = self.doc['lookup3']
        calls, = group['calls'].values()
        left, right = [row for row in calls if row[0] in (604, 835)]
        self.assertNotEqual(left[2], right[2])
        left[2], right[2] = right[2], left[2]
        with self.assertRaisesRegex(ValueError, 'clone comparisons'):
            self.replay()

    def test_extra_cfa_byte(self):
        self.doc['prune7']['helper']['unwind']['cfa'] += '00'
        with self.assertRaisesRegex(ValueError, 'CFA control'):
            self.replay()

    def test_same_width_wrong_scale(self):
        parent = self.doc['prune']['parent']
        _, f = parent['functions'].popitem()
        literal, = [d for off, _, _, d in f['fields'] if off == 2045]
        self.assertEqual(literal, ['bytes', '000000000000f03f'])
        literal[1] = '0000000000000040'
        key = self.v['sha'](self.v['encoded'](f))
        parent['functions'][key] = f
        for r in parent['matches'].values():
            r['key'] = key
        with self.assertRaises((ValueError, SystemExit)):
            self.replay()
