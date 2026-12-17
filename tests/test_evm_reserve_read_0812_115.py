import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-reserve-read-0812-partial"
spec = importlib.util.spec_from_file_location("evm_reserve_read_0812", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmReserveRead0812Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.builds = json.loads(packet.BUILDS.read_text())

    def test_partial_facts(self):
        f = packet.facts(self.image, self.builds)
        self.assertEqual(f["target"], {"start": "0x38e64b0", "size": 2191})
        self.assertEqual(f["built_size"], 2139)
        self.assertFalse(f["byte_match"])
        self.assertEqual(f["calls"], {"target": 34, "built": 34})
        self.assertFalse(f["same_call_order"])
        self.assertEqual(f["instructions"], {"target": 437, "built": 424})
        self.assertEqual(f["shape_diff_lines"], 277)

    def test_swapped_callee_rejected(self):
        builds = copy.deepcopy(self.builds)
        for r in builds["k2"]["relocations"]:
            if "15utilization_f64" in r["symbol"]:
                r["symbol"] = r["symbol"].replace("15utilization_f64", "15utilization_bps")
        with self.assertRaises(ValueError):
            packet.facts(self.image, builds)

    def test_dropped_call_rejected(self):
        builds = copy.deepcopy(self.builds)
        builds["k2"]["relocations"] = [r for r in builds["k2"]["relocations"] if "describe" not in r["symbol"]]
        with self.assertRaises(ValueError):
            packet.facts(self.image, builds)

    def test_wrong_target_digest_rejected(self):
        data = bytearray(packet.TARGET.read_bytes()[:4096])
        with self.assertRaises(ValueError):
            packet.Image(bytes(data))


if __name__ == "__main__":
    unittest.main()
