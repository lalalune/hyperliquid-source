import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-received-event-decoder'
spec = importlib.util.spec_from_file_location('evm_received_event_decoder', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmReceivedEventDecoderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())

    def test_facts(self):
        f = packet.facts(self.image)
        self.assertEqual(f['topic0'], '0x88a5966d370b9919b20f3e2c13ff65706f196a4e32cc2c12bf57088f88525874')
        self.assertEqual(f['emitter'], '0x' + '22' * 20)

    def test_keccak_known_answer(self):
        self.assertEqual(packet.keccak256(b'Transfer(address,address,uint256)').hex(),
                         'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef')

    def test_wrong_signature_rejected(self):
        old = packet.SIGNATURE
        packet.SIGNATURE = b'Received(address,uint128)'
        try:
            with self.assertRaises(ValueError):
                packet.facts(self.image)
        finally:
            packet.SIGNATURE = old

    def test_wrong_emitter_rejected(self):
        old = packet.EMITTER
        packet.EMITTER = bytes.fromhex('33' * 20)
        try:
            with self.assertRaises(ValueError):
                packet.facts(self.image)
        finally:
            packet.EMITTER = old


if __name__ == '__main__':
    unittest.main()
