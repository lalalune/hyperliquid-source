import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-a-child-census'
spec = importlib.util.spec_from_file_location('children', PACKET / 'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ConstructorCensus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = m.v.Image(ROOT / 'artifacts/node/115/hl-node', target=True)
        cls.rows = json.loads((PACKET / 'records.json').read_text())['rows']
        cls.data = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())

    def source(self, row):
        off = row['source_offset']
        return self.data[off:off+row['end']-row['start']]

    def test_complete_comparisons(self):
        for row in self.rows:
            self.assertTrue(m.verify(self.target, row, self.source(row))['relocation_qualified'])
            self.assertFalse(row['credited'])

    def test_each_target_byte_corruption(self):
        for row in self.rows:
            original = self.target.read('.text', row['start'], row['end']-row['start'])
            for i in range(len(original)):
                changed = bytearray(original)
                changed[i] ^= 1
                target = copy.copy(self.target)
                target.read = lambda *args: bytes(changed)
                with self.assertRaises(ValueError, msg=f"{row['start']:x}+{i}"):
                    m.verify(target, row, self.source(row))

    def test_different_callee_rejected(self):
        for row in self.rows:
            for field in row['relocations']:
                target = copy.copy(self.target)
                target.got = dict(target.got)
                target.got[field['target_slot']] += 16
                with self.assertRaisesRegex(ValueError, 'callee'):
                    m.verify(target, row, self.source(row))

    def test_every_table_binding_rejected_if_redirected(self):
        for row in self.rows:
            case = next(c for c in m.CASES if c['start'] == row['start'])
            for table in case['tables']:
                target = copy.copy(self.target)
                target.got = dict(target.got)
                target.got[table + 32] += 16
                with self.assertRaisesRegex(ValueError, 'table binding'):
                    m.verify(target, row, self.source(row))

    def test_extent_and_source_rejected(self):
        for row in self.rows:
            with self.assertRaisesRegex(ValueError, 'extent'):
                m.verify(self.target, row, self.source(row)[:-1])
            source = bytearray(self.source(row))
            source[0] ^= 1
            with self.assertRaisesRegex(ValueError, 'digest'):
                m.verify(self.target, row, source)


if __name__ == '__main__':
    unittest.main()
