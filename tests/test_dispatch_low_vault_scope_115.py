"""RE-010 arm 7. Check the committed link against the authenticated node offline."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-low-vault-scope'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'needs pyelftools and node #115')
class VaultScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('vault_scope_115', PACKET / 'verify.py')
        cls.v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.v)
        cls.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        cls.record = json.loads((PACKET / 'records.json').read_text())

    def test_replay(self):
        import subprocess
        import sys
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual(self.record['equal_non_relocation_bytes'], 113)
        self.assertEqual(self.record['raw_equal_bytes'], 115)

    def test_redirected_calls_and_tag(self):
        target = bytes.fromhex(self.record['target_hex'])
        self.assertEqual(self.v.controls(self.record, self.source, target), 9)

    def test_wrong_kind_or_symbol(self):
        fields = self.record['relocations']
        for change in (dict(kind=9), dict(symbol=fields[1]['symbol']), dict(addend=0)):
            mutated = [dict(fields[0], **change), *fields[1:]]
            with self.assertRaisesRegex(ValueError, 'wrong field'):
                self.v.verify_body(self.source, self.record['compiled_start'], mutated, 'compiled')
