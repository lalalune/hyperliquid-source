"""RE-010 tree clone. Replay the linked function and challenge every call field."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-low-tree-clone'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class TreeClone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('tree_clone_115', PACKET / 'verify.py')
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        cls.record = json.loads((PACKET / 'records.json').read_text())
        cls.target = bytes.fromhex(cls.record['target_hex'])
        cls.fields = cls.record['relocations']

    def test_replay(self):
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual(len(self.source), 228)
        self.assertEqual(self.record['equal_non_relocation_bytes'], 192)
        self.assertEqual(self.record['start'], 0x5133380)
        self.assertEqual([f['offset'] for f in self.fields],
                         [42, 72, 176, 182, 189, 195, 210, 218, 224])
        self.assertEqual(self.packet.controls(self.record, self.source, self.target), 19)

    def test_reject_substitutions(self):
        for i, field in enumerate(self.fields):
            for change in (dict(kind=1), dict(symbol='memcpy'),
                           dict(width=8), dict(addend=0), dict(offset=field['offset']+1)):
                fields = self.fields.copy()
                fields[i] = dict(field, **change)
                with self.subTest(field=i, change=change), self.assertRaises(ValueError):
                    self.packet.validate(self.source, self.record['compiled_start'], fields, 'compiled')

    def test_panic_location_is_content_checked(self):
        from unittest.mock import patch
        p = self.packet
        with p.v.NODE.open('rb') as stream:
            elf = p.ELFFile(stream)
            original = p.read
            for where in (0x4449e9, 0x64a3eb8 + 8):
                def corrupt(elf, address, size):
                    data = bytearray(original(elf, address, size))
                    if address == where:
                        data[-1] ^= 1
                    return bytes(data)
                with patch.object(p, 'read', corrupt), self.assertRaisesRegex(ValueError, 'map location'):
                    p.location(elf, 0x64a3eb8)

    def test_wrong_specialization(self):
        p = self.packet
        fields = self.fields.copy()
        fields[0] = dict(fields[0], tree=fields[1]['tree'])
        record = dict(self.record, relocations=fields)
        fdes = {p.START: p.START+p.SIZE, 0x521b4d0: 0x521b4d0+968}
        with p.v.NODE.open('rb') as stream, self.assertRaisesRegex(ValueError, 'tree binding'):
            p.replay(p.ELFFile(stream), fdes, record, self.source)
