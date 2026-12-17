import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-head-check-38bee80-partial"
spec = importlib.util.spec_from_file_location("evm_head_check_38bee80", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmHeadCheck38bee80Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.built = packet.BUILT.read_bytes()

    def test_partial_facts(self):
        f = packet.facts(self.image, self.built)
        self.assertEqual(f["target"], {"start": "0x38bee80", "size": 660, "lsda": None})
        self.assertEqual(f["built_size"], 655)
        self.assertFalse(f["byte_match"])
        self.assertEqual(f["callers"], ["0x38bfdbc"])
        self.assertEqual(f["zero_compares"], {"target": 75, "built": 75})
        self.assertTrue(f["zero_check_order_equal"])
        self.assertEqual(f["instructions"], {"target": 167, "built": 166})
        self.assertEqual(f["shape_diff_lines"], 23)

    def test_wrong_offset_model_rejected(self):
        built = bytearray(self.built)
        at = built.find(bytes([0x80, 0x7F, 0x30, 0x00]))
        self.assertGreater(at, 0)
        built[at + 2] = 0x60
        with self.assertRaises(ValueError):
            packet.facts(self.image, bytes(built))

    def test_call_rejected(self):
        with self.assertRaises(ValueError):
            packet.facts(self.image, self.built[:4] + bytes([0xE8, 0, 0, 0, 0]) + self.built[4:])

    def test_wrong_target_digest_rejected(self):
        with self.assertRaises(ValueError):
            packet.Image(packet.TARGET.read_bytes()[:4096])


if __name__ == "__main__":
    unittest.main()
