"""RE-010 arm 29, recording router. Replay the linked selector and challenge every call field."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3924-recording-spot-keys'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class RecordingSpotKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('recording_spot_keys_115', PACKET / 'verify.py')
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        cls.record = json.loads((PACKET / 'records.json').read_text())
        cls.target = bytes.fromhex(cls.record['target_hex'])
        cls.fields = cls.record['relocations']

    def test_replay(self):
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual(len(self.source), 246)
        self.assertEqual(self.record['equal_non_relocation_bytes'], 226)
        self.assertEqual(self.record['caller'], 0x4e0fede)
        self.assertEqual(self.record['twin']['non_relocation_differences'], [0x2a, 0x2b])
        self.assertEqual(self.packet.controls(self.record, self.source, self.target), 11)

    def test_reject_substitutions(self):
        for i, field in enumerate(self.fields):
            for change in (dict(kind=2), dict(symbol=self.fields[i-1]['symbol']),
                           dict(width=8), dict(addend=0), dict(offset=field['offset']+1)):
                fields = self.fields.copy()
                fields[i] = dict(field, **change)
                with self.subTest(field=i, change=change), self.assertRaises(ValueError):
                    self.packet.validate(self.source, self.record['compiled_start'], fields, 'compiled')

    def test_guards_and_tags(self):
        for marker in ('4883fb65', '80ba1c4e000000', '66c7075801',
                       '66bd0801', '66bd0701', '6641c70424a201'):
            with self.subTest(marker=marker):
                bad = bytearray(self.target)
                pattern = bytes.fromhex(marker)
                bad[bad.index(pattern)+len(pattern)-1] ^= 1
                self.assertFalse(self.packet.v.compare(self.source, bad, self.fields)
                                 ['relocation_qualified'])
