import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-uint32-decoder-cgu'
spec = importlib.util.spec_from_file_location('evm_uint32_decoder_cgu', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmUint32DecoderCguTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.builds = json.loads(packet.BUILDS.read_text())

    def test_facts(self):
        f = packet.facts(self.image, self.builds)
        self.assertEqual(f['helper_type_name'], '(uint32)')
        self.assertEqual(len(f['call_sites']), 9)
        self.assertTrue(f['cgu5']['control']['matches'])
        self.assertEqual(f['cgu5']['tuple']['size'], 351)
        self.assertEqual(f['cgu5']['tuple']['matches_without_sret_move_at'], [[252, [234, 239, 286, 347]]])
        self.assertEqual(f['default']['tuple']['size'], 392)

    def test_flipped_byte_rejected(self):
        builds = copy.deepcopy(self.builds)
        body = bytearray.fromhex(builds['cgu5']['tuple']['hex'])
        body[0] ^= 1
        builds['cgu5']['tuple']['hex'] = body.hex()
        with self.assertRaises(ValueError):
            packet.facts(self.image, builds)

    def test_wrong_helper_name_rejected(self):
        old = packet.HELPER_NAME
        packet.HELPER_NAME = b'uint32'
        try:
            with self.assertRaises(ValueError):
                packet.facts(self.image, self.builds)
        finally:
            packet.HELPER_NAME = old

    def test_wrong_call_sites_rejected(self):
        old = packet.CALLERS
        packet.CALLERS = old[:-1]
        try:
            with self.assertRaises(ValueError):
                packet.facts(self.image, self.builds)
        finally:
            packet.CALLERS = old

    def test_wrong_binding_rejected(self):
        old = packet.BINDINGS
        packet.BINDINGS = dict(old, type_check_fail_token=0x3897b00)
        try:
            with self.assertRaises(ValueError):
                packet.facts(self.image, self.builds)
        finally:
            packet.BINDINGS = old


if __name__ == '__main__':
    unittest.main()
