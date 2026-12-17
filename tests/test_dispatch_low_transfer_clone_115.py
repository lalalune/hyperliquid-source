"""RE-010 transfer clone. Replay the linked function and challenge every call field."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-low-transfer-clone'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class TransferClone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('transfer_clone_115', PACKET / 'verify.py')
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        cls.record = json.loads((PACKET / 'records.json').read_text())
        cls.target = bytes.fromhex(cls.record['target_hex'])
        cls.fields = cls.record['relocations']

    def test_replay(self):
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual(len(self.source), 271)
        self.assertEqual(self.record['equal_non_relocation_bytes'], 239)
        self.assertEqual(self.record['start'], 0x5133830)
        self.assertEqual([f['offset'] for f in self.fields],
                         [59, 86, 115, 140, 221, 235, 259, 267])
        self.assertEqual(self.packet.controls(self.record, self.source, self.target), 17)

    def test_reject_substitutions(self):
        for i, field in enumerate(self.fields):
            for change in (dict(kind=2), dict(symbol='memcpy' if field['symbol']!='memcpy' else '_rjem_malloc'),
                           dict(width=8), dict(addend=0), dict(offset=field['offset']+1)):
                fields = self.fields.copy()
                fields[i] = dict(field, **change)
                with self.subTest(field=i, change=change), self.assertRaises(ValueError):
                    self.packet.validate(self.source, self.record['compiled_start'], fields, 'compiled')

    def test_payload_and_cleanup(self):
        for marker in ('0fb64644', '488b5e10', '498b6c2428', '410f10442430',
                       '418b442440', '4885db740e', '4889de31d2'):
            with self.subTest(marker=marker):
                bad = bytearray(self.target)
                pattern = bytes.fromhex(marker)
                bad[bad.index(pattern)+len(pattern)-1] ^= 1
                self.assertFalse(self.packet.v.compare(self.source, bad, self.fields)
                                 ['relocation_qualified'])

    def test_reject_swapped_calls_even_with_consistent_field_records(self):
        for i, j in [(0, 1), (4, 6)]:
            bad = bytearray(self.target)
            fields = self.fields.copy()
            other = fields[j]['target_destination']
            fields[i] = dict(fields[i], target_destination=other,
                             target_callee=fields[j]['target_callee'])
            off = fields[i]['offset']
            delta = other - (self.record['start'] + off + 4)
            bad[off:off+4] = delta.to_bytes(4, 'little', signed=True)
            with self.assertRaisesRegex(ValueError, 'wrong destination'):
                self.packet.validate(bad, self.record['start'], fields, 'target')
