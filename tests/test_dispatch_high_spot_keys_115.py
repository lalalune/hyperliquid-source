"""RE-010 arm 29. Replay the linked selector and challenge every call field."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-high-spot-keys'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class SpotKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('spot_keys_115', PACKET / 'verify.py')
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
        self.assertEqual(self.packet.controls(self.record, self.source, self.target), 504)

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

    def test_partition_and_recording_layout(self):
        self.assertGreaterEqual(self.record['start'], 0x51c1890)
        self.assertEqual(self.record['start'], 0x59d9bb0)
        self.assertEqual(self.record['end'], 0x59d9ca6)
        self.assertEqual(self.source[42:46], bytes.fromhex('1c4e0000'))
        stale = bytearray(self.source)
        stale[42:46] = bytes.fromhex('ac420000')
        self.assertFalse(self.packet.v.compare(stale, self.target, self.fields)['relocation_qualified'])
