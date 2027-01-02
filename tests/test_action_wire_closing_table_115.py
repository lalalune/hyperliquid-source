import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3912-action-wire-closing-table'
spec = importlib.util.spec_from_file_location('action_wire_closing_table', PACKET / 'close.py')
close = importlib.util.module_from_spec(spec)
spec.loader.exec_module(close)


class ActionWireClosingTable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = close.Node()
        cls.rows = close.load('functions.tsv')

    def test_every_row_is_one_function(self):
        starts = [int(r['start'], 16) for r in self.rows]
        self.assertEqual(starts, sorted(set(starts)))
        self.assertTrue(all(self.node.ends[s] == int(r['end'], 16) for s, r in zip(starts, self.rows)))

    def test_summary_is_the_sum_of_the_tables(self):
        made = close.summary(self.rows, close.load('callees.tsv'), close.load('data.tsv'))
        self.assertEqual(json.loads(json.dumps(made)), json.loads((PACKET / 'summary.json').read_text(encoding='utf-8')))

    def test_columns_follow_from_node_115(self):
        self.assertEqual(close.check(self.node, self.rows[::60]), [])
        changed = [dict(r, calls=int(r['calls']) + 1) for r in self.rows[::600]]
        self.assertEqual(len(close.check(self.node, changed)), len(changed))

    def test_stored_unwind_records_give_the_bytes_of_node_115(self):
        layout, by_start = close.register.Layout(self.node.unwind), {int(r['start'], 16): r for r in self.rows}
        for row in close.own_records():
            self.assertIsNone(close.filled(layout, row), hex(row['start']))
            self.assertEqual(by_start[row['start']]['unwind'], 'equal')
            blob = bytearray.fromhex(row['fde'])
            blob[-1] ^= 1
            self.assertIsNotNone(close.filled(layout, dict(row, fde=blob.hex())))
        for row in close.other_records():
            self.assertEqual(close.other_result(self.node, row), row['result'], hex(row['start']))

    def test_frame_program_of_known_bodies(self):
        # push rbx; sub rsp, 16; add rsp, 16; pop rbx; ret
        made, why = close.frame.program(self.node.md, bytes.fromhex('534883ec104883c4105bc3'))
        self.assertIsNone(why)
        self.assertEqual(made.hex(), '410e10440e208302440e10410e08')
        self.assertEqual(close.frame.program(self.node.md, bytes.fromhex('4889ecc3'))[1], 'move to rsp')


if __name__ == '__main__':
    unittest.main()
