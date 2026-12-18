"""RE-010 #3924. Recording copy of the SendToEvmWithData key selector (0x58c1ac0)."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-evm-keys-recording-58c1ac0'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class EvmKeysRecording(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('evm_keys_recording_115', PACKET / 'verify.py')
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        cls.record = json.loads((PACKET / 'records.json').read_text())
        cls.target = bytes.fromhex(cls.record['target_hex'])
        cls.fields = cls.record['relocations']

    def test_replay(self):
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual(len(self.source), 438)
        self.assertEqual(self.record['equal_non_relocation_bytes'], 414)
        self.assertEqual(self.record['non_relocation_bytes'], 414)
        self.assertEqual(self.record['caller'], 0x4e0fd9f)
        self.assertEqual(self.packet.controls(self.record, self.source, self.target), 14)

    def test_layout_is_the_only_difference(self):
        for other in ('0x23992e0', '0x58c1900'):
            self.assertEqual(self.record['layout_differences'][other],
                             [[40, '0x42ac', '0x4e1c'], [189, '0x7c0', '0x1330']])

    def test_reject_substitutions(self):
        for i, field in enumerate(self.fields):
            for change in (dict(kind=2), dict(symbol=self.fields[i-1]['symbol']),
                           dict(width=8), dict(addend=0), dict(offset=field['offset']+1)):
                fields = self.fields.copy()
                fields[i] = dict(field, **change)
                with self.subTest(field=i, change=change), self.assertRaises(ValueError):
                    self.packet.ek.validate(self.source, self.record['compiled_start'], fields, 'compiled')


if __name__ == '__main__':
    unittest.main()
