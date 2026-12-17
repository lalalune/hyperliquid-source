"""Static checks for RE-012 #3911 at the upper TCP writer poll."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-012-i3911-b-lz4-dictionary'
V = runpy.run_path(str(P / 'verify.py'))


class Dictionary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = V['Image'](ROOT / 'artifacts/node/115/hl-node')
        cls.start = V['START']
        cls.code = cls.node.read(cls.start, cls.node.fdes[cls.start]['end'] - cls.start)

    def test_writer(self):
        record = json.loads((P / 'records.json').read_text())
        self.assertEqual(V['bp'].digest(self.node.data), V['support']['SHA'])
        self.assertEqual(record['target_sha256'], V['support']['SHA'])
        self.assertEqual(record['target'], V['target'](self.code, self.node.slots))
        self.assertEqual(record['credited_bytes'], 0)
        self.assertNotEqual(record['rebuilt']['size'], len(self.code))

    def test_cutoff_width_and_branch_controls(self):
        for addr in [0x5ab5cc9, 0x5ab5cd3, 0x5ab5cd4, 0x5ab5cdf, 0x5ab5ce5,
                     0x5ab5df8, 0x5ab5dfe]:
            code = bytearray(self.code)
            code[addr - self.start] ^= 1
            with self.subTest(addr=hex(addr)), self.assertRaises(ValueError):
                V['target'](code, self.node.slots)
        with self.assertRaises(ValueError):
            V['target'](self.code[:-1], self.node.slots)

    def test_each_call_and_resolved_slot(self):
        for site, (slot, dest) in V['CALLS'].items():
            code = bytearray(self.code)
            code[site - self.start + 2] ^= 8
            with self.subTest(site=hex(site)), self.assertRaises(ValueError):
                V['target'](code, self.node.slots)
            slots = dict(self.node.slots)
            slots[slot] = dest ^ 16
            with self.subTest(slot=hex(slot)), self.assertRaises(ValueError):
                V['target'](self.code, slots)
