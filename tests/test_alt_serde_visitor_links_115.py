"""Replay content and layout based linking of Serde bodies on node #115."""
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-alt-serde-visitor-links'
SPEC = importlib.util.spec_from_file_location('alt_serde_links', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class SerdeVisitorLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = REBUILD.WITNESS.Image()
        cls.document, cls.placed, _, cls.plans = REBUILD.build(cls.image)

    def test_replay_matches_committed_packet(self):
        self.assertEqual(self.placed, (PACKET / 'placed.bin').read_bytes())
        self.assertEqual(self.document, json.loads((PACKET / 'comparison.json').read_text()))

    def test_predictions_ignore_every_operand_in_scope(self):
        """Overwrite all operands of all windows in the packet, then predict again."""
        symbols, windows = REBUILD.inputs()
        original = self.image.text
        damaged = bytearray(original)
        for row, window in zip(symbols['windows'], windows, strict=True):
            for field in row['options'][0]['fields']:
                struct.pack_into('<I', damaged, window['start'] - self.image.text_va + field['offset'], 0x7fffffff)
        try:
            self.image.text = bytes(damaged)
            linker = REBUILD.Linker(self.image, symbols, windows)
            linker.prepare()
            plans = [[[linker.predict(f, w['start']) for f in o['fields']] for o in r['options']]
                     for r, w in zip(symbols['windows'], windows, strict=True)]
        finally:
            self.image.text = original
        self.assertEqual(plans, self.plans)

    def test_changed_contents_are_not_found(self):
        symbols, windows = REBUILD.inputs()
        linker = REBUILD.Linker(self.image, symbols, windows)
        jumps = tables = 0
        for row, window in zip(symbols['windows'], windows, strict=True):
            start = window['start']
            for field in row['options'][0]['fields']:
                if 'jump' in field and jumps < 50:
                    cells = [list(c) for c in field['jump']]
                    cells[-1][1] += 1
                    self.assertEqual(linker.jump_table(start, cells), [])
                    jumps += 1
                if 'table' in field and tables < 50:
                    self.assertEqual(linker.tables([*field['table'][:-1], field['table'][-1] + '\x7f']), [])
                    tables += 1
        self.assertEqual((jumps, tables), (50, 50))

    def test_summary_counts(self):
        summary = self.document['summary']
        self.assertEqual(summary['jump_table_order_inversions'], 0)
        self.assertEqual(summary['outcome']['raw-equal'], 503)
        self.assertEqual(summary['raw_equal_bytes'], [386859, 407430])
        for rule in ('import', 'jump-table', 'constant-pool', 'unique-content'):
            self.assertNotIn('refuted', summary['rules'][rule])


if __name__ == '__main__':
    unittest.main()
