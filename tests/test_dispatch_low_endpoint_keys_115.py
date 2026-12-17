"""RE-010 arms 69 and 81. Replay the linked selector and challenge every call field."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-low-endpoint-keys'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class EndpointKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('endpoint_keys_115', PACKET / 'verify.py')
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        cls.record = json.loads((PACKET / 'records.json').read_text())
        cls.target = bytes.fromhex(cls.record['target_hex'])
        cls.fields = cls.record['relocations']

    def test_replay(self):
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual(len(self.source), 431)
        self.assertEqual(self.record['equal_non_relocation_bytes'], 399)
        self.assertEqual([(r['index'], r['call']) for r in self.record['callers']],
                         [(69, 0x246d08c), (81, 0x23921ec)])
        self.assertEqual(self.packet.controls(self.record, self.source, self.target), 17)

    def test_reject_substitutions(self):
        for i, field in enumerate(self.fields):
            for change in (dict(kind=2), dict(symbol='memcpy' if field['symbol']!='memcpy' else '_rjem_malloc'),
                           dict(width=8), dict(addend=0), dict(offset=field['offset']+1)):
                fields = self.fields.copy()
                fields[i] = dict(field, **change)
                with self.subTest(field=i, change=change), self.assertRaises(ValueError):
                    self.packet.validate(self.source, self.record['compiled_start'], fields, 'compiled')

    def test_guards_and_tags(self):
        for marker in ('3da2010000', '4180bfac42000000', '66bd0801', '66bd0701',
                       '48c744242004000000', '66c703a201'):
            with self.subTest(marker=marker):
                bad = bytearray(self.target)
                pattern = bytes.fromhex(marker)
                bad[bad.index(pattern)+len(pattern)-1] ^= 1
                self.assertFalse(self.packet.v.compare(self.source, bad, self.fields)
                                 ['relocation_qualified'])
