"""Static #115 delay report row collector 0x477cb30 against the committed rebuild."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-012-i3911-delay-collect'
proof = runpy.run_path(str(HERE / 'check.py'))
bp, dest = proof['bp'], proof['dest']
START, END, FIELDS = proof['START'], proof['END'], proof['FIELDS']


class DelayCollect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof['Image'](ROOT / 'artifacts/node/115/hl-node')
        cls.report = json.loads((HERE / 'records.json').read_text())
        cls.row, = cls.report['records']
        cls.src = (HERE / 'rebuilt.bin').read_bytes()
        cls.native = cls.node.read(START, END - START)

    def test_target_extent_and_caller(self):
        self.assertEqual(bp.digest(self.node.data), proof['SHA'])
        self.assertEqual(self.node.fdes[START]['end'], END)
        self.assertEqual(self.native.hex(), self.row['target_hex'])
        self.assertEqual(bp.digest(self.native), self.row['target_body_sha256'])
        self.assertEqual(bp.digest(self.src), self.row['source_body_sha256'])
        call = self.node.read(0x476be50, 10)
        self.assertEqual(dest(call, 0x476be50, 6), START)

    def test_body_outside_link_fields(self):
        fields = self.row['relocations']
        self.assertEqual([(f['offset'], f['kind'], f['addend']) for f in fields],
                         [(o, 9 if t in proof['GOT'] else 4, -4) for o, t in FIELDS])
        result = bp.compare(self.src, self.native, fields)
        self.assertEqual(result, self.row['comparison'])
        self.assertTrue(result['relocation_qualified'])
        self.assertEqual((result['equal_non_relocation_bytes'], result['non_relocation_bytes']), (1700, 1700))
        for off, target in FIELDS:
            self.assertEqual(dest(self.native, START, off), target)

    def test_flips_rejected(self):
        fields = self.row['relocations']
        for i, byte in enumerate(self.native):
            bad = self.native[:i] + bytes([byte ^ 1]) + self.native[i+1:]
            self.assertFalse(bp.compare(self.src, bad, fields)['relocation_qualified']
                             and all(dest(bad, START, o) == t for o, t in FIELDS), i)

    def test_source_controls(self):
        loc = (HERE / 'location/src/lib.rs').read_text()
        self.assertIn('pub fn key(self) -> String', loc)
        log = (HERE / 'offline.log').read_text()
        self.assertIn('key(&self): 1772', log)
        self.assertIn('key(self), as committed: 1788', log)


if __name__ == '__main__':
    unittest.main()
