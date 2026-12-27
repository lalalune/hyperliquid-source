"""Owner moves between the function lists of action-wire, fees, bridge and transport (node #115): tables, registry and controls.

`owner_moves.py --check` derives the evidence again from the binary; this test does not need the binary."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves'
spec = importlib.util.spec_from_file_location('four_list_owner_moves', PACKET / 'owner_moves.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
sys.path.append(str(tool.OWNERS))
from moved import TABLE, restore  # noqa: E402

LATER = TABLE.with_name('agreed-vaults-moves.tsv')  # moved after the lists were counted; action-wire was counted again since, the bridge list still lacks 0x5597a60


class FourListOwnerMoves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = tool.moves()
        cls.lists = {c: tool.counted(c) for c in tool.LISTS}
        windows = [w for _, w in tool.windows()]
        if len({w['start'] for w in windows}) != len(windows):
            raise AssertionError('duplicate window start')
        cls.now = {w['start']: tool.owner(old if w['component'] == 'bridge' else w) for w, old in zip(windows, restore(windows, LATER), strict=True)}
        cls.end = {w['start']: w['end'] for w in windows}
        cls.moved = {a: r for a, r in cls.rows.items() if r['verdict'] == 'move'}

    def test_manifest(self):
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertEqual(len({x.split(None, 1)[1] for x in lines}), len(lines),
                         'duplicate manifest entry')
        self.assertEqual(sorted(p.name for p in PACKET.iterdir() if p.is_file()), sorted([x.split(None, 1)[1] for x in lines] + ['MANIFEST.sha256']))
        for line in lines:
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_every_row_is_explained(self):
        for a, r in self.rows.items():
            self.assertEqual(int(r['end'], 16) - a, int(r['bytes']), r['start'])
            self.assertIn(r['verdict'], ('move', 'no ruling yet', 'refused'))
            self.assertTrue(r['evidence'] and r['source'], r['start'])
            self.assertEqual(bool(r['reason_not_moved']), r['verdict'] != 'move', r['start'])

    def test_registry_has_the_moves(self):
        for a, r in self.moved.items():
            self.assertEqual((self.now[a], self.end[a]), ((r['new_owner'], r['new_tag']), int(r['end'], 16)), r['start'])

    def test_no_function_in_two_lists(self):
        self.assertEqual(tool.lists_agree(self.rows, self.lists, self.now), [])

    def test_corruption_is_noticed(self):
        a, r = next((a, r) for a, r in self.moved.items() if r['old_owner'] == 'fees' and r['new_owner'] == 'orderbook')
        self.assertTrue(tool.lists_agree(self.rows, {**self.lists, 'fees': {**self.lists['fees'], a: r}}, self.now))
        self.assertTrue(tool.lists_agree(self.rows, self.lists, {**self.now, a: ('fees', '')}))
        for c, mine in self.lists.items():
            gone = next(iter(mine))
            self.assertTrue(tool.lists_agree(self.rows, {**self.lists, c: {k: v for k, v in mine.items() if k != gone}}, self.now), c)

    def test_type_table_and_record_keep_the_moves(self):
        type_rows = tool.table(tool.OWNERS / 'type-owners.tsv')
        self.assertEqual(len({r['type'] for r in type_rows}), len(type_rows),
                         'duplicate type row')
        types = {r['type']: (r['owner'], r['basis']) for r in type_rows}
        holder_rows = tool.table(PACKET / 'holders.tsv')
        self.assertEqual(len({r['type'] for r in holder_rows}), len(holder_rows),
                         'duplicate holder row')
        for r in holder_rows:
            self.assertEqual(types[r['type']][0], 'component:' + r['owner_after'], r['type'])
            if r['owner_before'] != r['owner_after']:
                self.assertEqual(types[r['type']][1], 'holder', r['type'])
        moved_rows = tool.table(tool.OWNERS / 'moved-windows.tsv')
        self.assertEqual(len({r['start_va'] for r in moved_rows}), len(moved_rows),
                         'duplicate moved window')
        recorded = {int(r['start_va'], 16): (r['new_component'], r['new_dependency']) for r in moved_rows}
        for a, r in self.moved.items():
            self.assertEqual(recorded[a], (r['new_owner'], r['new_tag']), r['start'])

    def test_progress_uses_the_lists(self):
        components = json.loads((ROOT / 'research/progress.json').read_text())['components']
        for c, mine in self.lists.items():
            self.assertEqual(components[c]['total_function_windows'], len(mine), c)


if __name__ == '__main__':
    unittest.main()
