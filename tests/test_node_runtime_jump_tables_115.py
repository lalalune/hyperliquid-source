"""RE-012 node-runtime jump tables (issue 3927): every equal table in tables.json and tables-windows.json holds, in the node, cells that land
inside its window, and the claimed objects add up."""
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-runtime-jump-tables'
sys.path.insert(0, str(PACKET))


class NodeRuntimeJumpTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import jumptables
        cls.node = jumptables.Image(jumptables.NODE.read_bytes())
        cls.data = json.loads((PACKET / 'tables.json').read_text())
        census = json.loads((ROOT / 'research/work-items/RE-008-alt-state-type-decoders/census.json').read_text())
        cls.ends = {hex(w['start']): w['end'] for w in census['windows']}
        cls.windows = json.loads((PACKET / 'tables-windows.json').read_text())
        for t in cls.windows['tables']:
            cls.ends.setdefault(t['window'], jumptables.registered(int(t['window'], 16))['end'])

    def check_cells(self, data):
        spans = [(int(t['table'], 16), int(t['end'], 16), t['window']) for t in data['tables']
                 if t.get('verdict') == 'equal']
        for obj in data['objects']:
            base = int(obj['address'], 16)
            window = next(w for lo, hi, w in spans if lo <= base < hi)
            start, end = int(window, 16), self.ends[window]
            for o in range(0, obj['size'], 4):
                self.assertTrue(start <= self.node.i32(base + o) + base < end, (obj['address'], o))
        for t in data['tables']:
            if t.get('verdict') != 'equal':
                continue
            for f in t['fields']:
                p = int(t['window'], 16) + f
                self.assertEqual(p + 4 + self.node.i32(p), int(t['table'], 16))

    def test_window_mode_tables(self):
        self.check_cells(self.windows)
        whole = [o for o in self.windows['objects'] if o['covered'] == 'whole']
        self.assertEqual(len(whole), 28)
        self.assertEqual(sum(o['size'] for o in whole), 972)
        self.assertEqual(self.windows['equal_bytes'], 972)
        self.assertEqual({t['window'] for t in self.windows['tables']},
                         {'0x40fb430', '0x526b810', '0x2e071c0', '0x2e075f0', '0x5a71040', '0x2ab0680', '0x2c96b90',
                          '0x2c864a0', '0x2c89e20', '0x5623270', '0x5625de0', '0x1702c60', '0x157af30', '0x15001f0',
                          '0x1543bc0', '0x1549760', '0x57c3800', '0x57c3d80', '0x57d1bd0', '0x2abfa20', '0x5aaa810', '0x5aaac40'})
        self.assertFalse(any('error' in t for t in self.windows['tables']))
        both = {o['address'] for o in self.data['objects']} & {o['address'] for o in whole}
        self.assertEqual(both, set())
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('Fresh compiler functions differ', log)
        self.assertIn('0x5654bf0 compiled bodies found: 0', log)

    def test_cells_land_inside_window(self):
        spans = [(int(t['table'], 16), int(t['end'], 16), t['window']) for t in self.data['tables']
                 if t.get('verdict') == 'equal']
        for obj in self.data['objects']:
            base = int(obj['address'], 16)
            window = next(w for lo, hi, w in spans if lo <= base < hi)
            start, end = int(window, 16), self.ends[window]
            for o in range(0, obj['size'], 4):
                self.assertTrue(start <= self.node.i32(base + o) + base < end, (obj['address'], o))

    def test_operand_points_at_table(self):
        for t in self.data['tables']:
            if t.get('verdict') != 'equal':
                continue
            for f in t['fields']:
                p = int(t['window'], 16) + f
                self.assertEqual(p + 4 + self.node.i32(p), int(t['table'], 16))

    def test_object_totals(self):
        whole = [o for o in self.data['objects'] if o['covered'] == 'whole']
        self.assertEqual(len(whole), 11)
        self.assertEqual(sum(o['size'] for o in whole), 5704)
        self.assertEqual(self.data['equal_bytes'], 5704)
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('does not reproduce 0x14aaab0', log)
        self.assertIn("16 [(1539, '67417790'), (6076, '5405ae4f')]", log)


if __name__ == '__main__':
    unittest.main()
