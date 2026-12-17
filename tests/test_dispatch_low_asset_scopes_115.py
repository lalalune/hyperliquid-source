"""RE-010 scope collectors and the seven shared asset arms."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-low-asset-scopes'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'needs pyelftools and node #115')
class AssetScopes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('asset_scopes_115', PACKET / 'verify.py')
        cls.v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.v)
        cls.data = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        cls.records = json.loads((PACKET / 'records.json').read_text())['records']

    def test_replay_and_bounds(self):
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual(len(self.data), 2563)
        self.assertEqual(sum(r['equal_non_relocation_bytes'] for r in self.records), 2443)
        self.assertEqual(sum(len(r['arms']) for r in self.records), 11)

    def test_reject_relocation_substitutions(self):
        for case, record in zip(self.v.CASES, self.records, strict=True):
            fields = record['relocations']
            offset = record['source_offset']
            source = self.data[offset:offset+case[2]]
            for change in (dict(kind=2), dict(symbol=fields[1]['symbol']), dict(addend=0)):
                with self.subTest(case=case[0], change=change), self.assertRaises(ValueError):
                    self.v.validate(case, source, record['compiled_start'],
                                    [dict(fields[0], **change), *fields[1:]], 'compiled')

    def test_reject_wrong_cancel_bound(self):
        for record in self.records[3:]:
            bad = bytearray.fromhex(record['target_hex'])
            bad[bad.index((10_001).to_bytes(4, 'little'))] ^= 1
            start = record['source_offset']
            source = self.data[start:start+len(bad)]
            result = self.v.v.compare(source, bad, record['relocations'])
            self.assertFalse(result['relocation_qualified'])
