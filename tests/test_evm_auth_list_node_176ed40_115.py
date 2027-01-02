import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-auth-list-node-176ed40"
spec = importlib.util.spec_from_file_location("evm_auth_node_176ed40", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
qspec = importlib.util.spec_from_file_location("evm_auth_node_176ed40_qualify", PACKET / "qualify.py")
qualify = importlib.util.module_from_spec(qspec)
qspec.loader.exec_module(qualify)

START, SIZE, RELOCS, RAW_EQUAL = 0x176ED40, 435, 5, 415


class EvmAuthListNode176ed40Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.bodies = packet.committed()
        cls.facts = packet.facts(cls.image, cls.bodies)
        cls.obj = json.loads((PACKET / "object.json").read_text(encoding='utf-8'))["object"]["authnode"]

    def test_linked_shape_equal(self):
        f = self.facts["authnode"]
        self.assertEqual(f["target"]["size"], SIZE)
        self.assertEqual(f["built_size"], SIZE)
        self.assertEqual(f["shape_diff_lines"], 0)
        self.assertEqual(f["target_call_destinations"], ["0x63f0a50"])
        self.assertEqual(f["callers"], ["0x176dad4"])

    def test_relocation_qualified(self):
        r = qualify.compare(self.image, START, self.obj)
        self.assertEqual(r["target"]["size"], SIZE)
        self.assertEqual(r["unmasked_unequal_offsets"], [])
        self.assertEqual(r["relocations"], RELOCS)
        self.assertEqual(r["masked_bytes"], 4 * RELOCS)
        self.assertEqual(r["raw_equal_bytes"], RAW_EQUAL)
        self.assertEqual((r["data_literals_checked"], r["data_literals_unequal"]), (0, 0))
        self.assertTrue(r["each_symbol_one_destination"])
        self.assertTrue(r["distinct_symbols_distinct_destinations"])
        self.assertEqual((PACKET / "object-authnode.bin").read_bytes(), bytes.fromhex(self.obj["hex"]))

    def test_destinations(self):
        r = qualify.compare(self.image, START, self.obj)
        dests = sorted({d for v in r["symbol_to_target"].values() for d in v})
        self.assertEqual(dests, ["0x63f0a50", "0x64df480", "0x64df498", "0x64df4a0"])

    def test_flipped_byte_rejected(self):
        obj = dict(self.obj)
        body = bytearray.fromhex(obj["hex"])
        body[0] ^= 1
        obj["hex"] = body.hex()
        self.assertEqual(qualify.compare(self.image, START, obj)["unmasked_unequal_offsets"], [0])

    def test_wrong_body_rejected(self):
        with self.assertRaises(ValueError):
            packet.facts(self.image, {"authnode": self.bodies["authnode"][:-1]})


if __name__ == "__main__":
    unittest.main()
