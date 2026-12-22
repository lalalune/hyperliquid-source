"""RE-012 node-runtime jump tables (issue 3927): every equal table in tables.json holds, in the node, cells that land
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
