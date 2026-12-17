"""RE-012 partial packet: home-node gate 0x4faca70 against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-home-node-gate'
SPEC = importlib.util.spec_from_file_location('home_node_gate_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class HomeNodeGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.model = (PACKET / 'model.bin').read_bytes()
        cls.document = VERIFY.build(cls.target, cls.model)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.model)
        self.assertEqual(self.records, self.document)

    def test_partial_numbers(self):
        c = self.records['comparison']
        self.assertEqual((self.records['target']['bytes'], self.records['model']['bytes']), (665, 665))
        self.assertEqual(self.records['target']['body_sha256'],
                         'a4334b5c017d5ed20c5b94ef3c14d3f7433064e301c62b61c758e82cf73e2448')
        self.assertFalse(self.records['model']['raw_equal'])
        self.assertEqual((c['target_instructions'], c['model_instructions']), (139, 141))
        self.assertEqual(c['aligned_equal_instructions'], 122)
        self.assertEqual(len(c['residual_hunks']), 9)
        self.assertEqual(self.records['controls_rejected'], 4)

    def test_literals_locations_and_calls(self):
        facts = self.records['facts']
        self.assertEqual(facts['0x91995c'], 'CONFIGURATION ERROR')
        self.assertEqual(facts['0x649f978'], 'Location len 16 line 971 col 25')
        self.assertEqual(facts['0x649f990'], 'Location len 16 line 991 col 37')
        self.assertEqual(facts['0x4facba5'], 'call 0x5138730')
        self.assertEqual(facts['0x4facbe3'], 'call 0x4f32560')

    def test_window_not_registered(self):
        registry = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for window in registry['windows']:
            self.assertFalse(window['start'] < VERIFY.END and VERIFY.START < window['end']
                             and 'home-node-gate' in window.get('source', {}).get('path', ''))


if __name__ == '__main__':
    unittest.main()
