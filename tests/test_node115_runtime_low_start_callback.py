"""Offline vtable, callback and CFI evidence for node #115."""
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-runtime-low-start-callback'


class StartupCallback(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((PACKET / 'records.json').read_text())

    def test_table_and_call_chain(self):
        for side in ['compiled', 'target']:
            desc = self.data[side + '_descriptor']
            self.assertEqual(struct.unpack('<6Q', bytes.fromhex(desc['header'])), (0, 8, 8, 0, 0, 0))
            frames = self.data[side + '_frames']
            self.assertEqual(desc['slots'], [[desc['address'] + 24 + i*8, 8, frames[j]['start'], 0]
                                             for i, j in enumerate((1, 2, 2))])
            for caller, frame in zip(self.data['callers'], frames[1:3]):
                code = bytes.fromhex(caller['raw_source' if side == 'compiled' else 'raw_target'])
                self.assertEqual(code[:5].hex(), '50488b3fe8')
                self.assertEqual(frame['start'] + 9 + struct.unpack_from('<i', code, 5)[0],
                                 frames[3]['start'])
        self.assertEqual(self.data['target_frames'][3]['start'], 0x2c7bb70)
        self.assertEqual((PACKET / 'compiled.hex').read_text().strip(), '50ffd758c3')
        self.assertEqual(self.data['rejected'], 16)

    def test_unwind(self):
        for a, b in zip(self.data['compiled_frames'], self.data['target_frames'], strict=True):
            self.assertEqual(a['raw_cie'], b['raw_cie'])
            for row in (a, b):
                fde = bytes.fromhex(row['raw_fde'])
                self.assertEqual(struct.unpack_from('<i', fde, 8)[0] + row['fde'] + 8, row['start'])
                self.assertEqual(row['fde'] + 4 - struct.unpack_from('<I', fde, 4)[0], row['cie'])
                self.assertEqual(fde[16:23], bytes([0, 65, 14, 16, 62 + row['end'] - row['start'], 14, 8]))
                self.assertFalse(any(fde[23:]))
