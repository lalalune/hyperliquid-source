"""RE-010 #3924. Both links and all 92 destinations of the group selector."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-010-node115-dispatch-low-group-router'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT/'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class GroupRouter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('group_router_115', P/'verify.py')
        cls.v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.v)
        cls.r, = json.loads((P/'records.json').read_bytes())['records']
        cls.source = bytes.fromhex((P/'rebuilt.hex').read_text())
        cls.target = bytes.fromhex(cls.r['target_hex'])
        cls.fields = cls.r['relocations']

    def test_static_replay(self):
        subprocess.run([sys.executable, '-B', str(P/'verify.py')], check=True)
        self.assertEqual(len(self.source), 374)
        self.assertEqual(len(self.fields), 12)
        self.assertEqual(self.r['equal_non_relocation_bytes'], 326)
        self.assertEqual(len(set(self.r['arm_offsets'])), 19)

    def test_reject_swapped_vault_destinations_on_either_side(self):
        for side, base, code in [('compiled', self.r['compiled_start'], self.source),
                                 ('target', self.v.START, self.target)]:
            bad = bytearray(code)
            off = 272
            dest = self.fields[5][side+'_destination']
            struct.pack_into('<i', bad, off, dest-base-off-4)
            self.assertTrue(self.v.v.compare(bad, code, self.fields)['relocation_qualified'])
            with self.assertRaisesRegex(ValueError, 'destination'):
                self.v.validate(bad, base, self.fields, side)

    def test_reject_metadata(self):
        for i, patch in [(0, dict(kind=4)), (0, dict(addend=-4)), (1, dict(kind=2)),
                         (2, dict(addend=0)), (3, dict(symbol=self.fields[1]['symbol'])),
                         (5, dict(width=8)), (9, dict(offset=306))]:
            fields = list(self.fields)
            fields[i] = dict(fields[i], **patch)
            with self.subTest(field=i, change=patch), self.assertRaises(ValueError):
                self.v.validate(self.source, self.r['compiled_start'], fields, 'compiled')

    def test_reject_table_change(self):
        for side, base in [('compiled', self.r['compiled_start']), ('target', self.v.START)]:
            data = bytearray.fromhex(self.r[side+'_table_hex'])
            table = self.fields[0][side+'_destination']
            # Replace the MultiSig recursion edge with the Noop empty-set edge.
            data[52*4:53*4] = data[:4]
            with self.assertRaisesRegex(ValueError, 'table destination'):
                self.v.decode_table(data, table, base)

    def test_reject_wrong_action_niche_and_oversize_tag(self):
        for pattern in [b'\x86\x00\x00\x00', b'\x58\x01', b'\xa2\x01']:
            bad = bytearray(self.source)
            bad[bad.index(pattern)] ^= 1
            self.assertFalse(self.v.v.compare(bad, self.target, self.fields)['relocation_qualified'])
