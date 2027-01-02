"""Static controls for the lower-address #115 ModifyAction arm."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wire-low-modify'
SPEC = importlib.util.spec_from_file_location('wire_modify', PACKET / 'verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class ModifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = V.Image(ROOT / 'artifacts/node/115/hl-node', True)
        cls.body = (PACKET / 'rebuilt.bin').read_bytes()
        cls.record = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))

    def test_exact_fde_and_caller(self):
        V.replay(self.node, self.body, self.record)
        self.assertEqual(self.record['comparison']['equal_non_relocation_bytes'], 562)
        self.assertEqual(self.record['driver_sha256'], V.digest((PACKET / 'driver.rs').read_bytes()))

    def test_short_body(self):
        with self.assertRaisesRegex(ValueError, 'extent'):
            V.replay(self.node, self.body[:-1], self.record)

    def test_call_and_literal_substitution(self):
        for i in range(16):
            changed = copy.deepcopy(self.record)
            changed['bindings'][i]['target'] = '0x3c25d80'
            with self.assertRaisesRegex(ValueError, 'target binding'):
                V.replay(self.node, self.body, changed)

    def test_wrong_kind(self):
        for row in self.record['relocations']:
            with self.assertRaises(ValueError):
                V.check_field(self.body, row['offset'], 2 if row['kind'] != 2 else 4)


if __name__ == '__main__':
    unittest.main()
