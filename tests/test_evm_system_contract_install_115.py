import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-system-contract-install'
spec = importlib.util.spec_from_file_location('evm_system_contract_install', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmSystemContractInstallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = packet.json.loads((PACKET / 'records.json').read_text())
        cls.bodies = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.bodies), self.recorded)

    def test_controls(self):
        packet.controls(self.image, self.bodies)

    def test_no_registry_dependency(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
