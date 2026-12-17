import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-position-38bebf0-partial"
spec = importlib.util.spec_from_file_location("evm_position_38bebf0", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmPosition38bebf0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.built = packet.BUILT.read_bytes()

    def test_partial_facts(self):
        f = packet.facts(self.image, self.built)
        self.assertEqual(f["target"], {"start": "0x38bebf0", "size": 651})
        self.assertEqual(f["built_size"], 653)
        self.assertFalse(f["byte_match"])
        self.assertEqual(f["instructions"], {"target": 147, "built": 147})
        self.assertTrue(f["call_order_equal"])
        self.assertEqual(f["calls"]["target"], {"call GOT": 5, "call L": 9})
        self.assertEqual(len(f["constants_in_both"]), len(packet.CONSTANTS))
        self.assertEqual(f["shape_diff"], ["-mov al, 2", "+mov byte ptr [rbx + 0x1c], 2"])

    def test_wrong_divisor_detected(self):
        imm = (10000).to_bytes(4, "little")
        self.assertEqual(self.built.count(imm), 2)
        f = packet.facts(self.image, self.built.replace(imm, (10001).to_bytes(4, "little")))
        self.assertNotIn("0x2710", f["constants_in_both"])
        self.assertGreater(len(f["shape_diff"]), 2)

    def test_wrong_row_size_detected(self):
        built = bytearray(self.built)
        at = built.find((0x510).to_bytes(4, "little"))
        self.assertGreater(at, 0)
        built[at + 1] = 0x06
        f = packet.facts(self.image, bytes(built))
        self.assertGreater(len(f["shape_diff"]), 2)

    def test_truncated_build_rejected(self):
        with self.assertRaises(ValueError):
            packet.facts(self.image, self.built + bytes([0x0F]))


if __name__ == "__main__":
    unittest.main()
