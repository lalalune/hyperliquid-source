import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3918-evm-tx-field-visitors'
spec = importlib.util.spec_from_file_location('evm_tx_field_visitors_115', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmTxFieldVisitors115Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = packet.json.loads((PACKET / 'records.json').read_text())
        cls.compiled = packet.load(cls.recorded)

    def test_recorded_comparison_and_jump_tables(self):
        self.assertEqual(packet.build_records(self.image, self.compiled), self.recorded)

    def test_controls(self):
        packet.controls(self.image, self.compiled)

    def test_forbid_unsafe_and_no_registry_dependency(self):
        self.assertIn('#![forbid(unsafe_code)]', (PACKET / 'harness/src/main.rs').read_text())
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
