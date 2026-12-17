import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-position-38bebf0"
spec = importlib.util.spec_from_file_location("evm_position_38bebf0", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
qspec = importlib.util.spec_from_file_location("evm_position_38bebf0_qualify", PACKET / "qualify.py")
qualify = importlib.util.module_from_spec(qspec)
qspec.loader.exec_module(qualify)


class EvmPosition38bebf0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.built = packet.BUILT.read_bytes()

    def test_linked_shape_facts(self):
        f = packet.facts(self.image, self.built)
        self.assertEqual(f["target"], {"start": "0x38bebf0", "size": 651})
        self.assertEqual(f["built_size"], 651)
        self.assertFalse(f["byte_match"])
        self.assertEqual(f["instructions"], {"target": 147, "built": 147})
        self.assertTrue(f["call_order_equal"])
        self.assertEqual(f["calls"]["target"], {"call GOT": 5, "call L": 9})
        self.assertEqual(len(f["constants_in_both"]), len(packet.CONSTANTS))
        self.assertEqual(f["shape_diff"], [])

    def test_wrong_divisor_detected(self):
        imm = (10000).to_bytes(4, "little")
        self.assertEqual(self.built.count(imm), 2)
        f = packet.facts(self.image, self.built.replace(imm, (10001).to_bytes(4, "little")))
        self.assertNotIn("0x2710", f["constants_in_both"])
        self.assertGreater(len(f["shape_diff"]), 0)

    def test_wrong_row_size_detected(self):
        built = bytearray(self.built)
        at = built.find((0x510).to_bytes(4, "little"))
        self.assertGreater(at, 0)
        built[at + 1] = 0x06
        f = packet.facts(self.image, bytes(built))
        self.assertGreater(len(f["shape_diff"]), 0)

    def test_object_relocation_qualified(self):
        obj = json.loads(PACKET.joinpath("object.json").read_text())["object"]
        self.assertEqual(bytes.fromhex(obj["hex"]), PACKET.joinpath("object-body.bin").read_bytes())
        r = qualify.compare(self.image, obj)
        self.assertEqual(r["target"]["size"], 651)
        self.assertEqual(r["unmasked_unequal_offsets"], [])
        self.assertEqual([r["raw_equal_bytes"], r["masked_bytes"], r["relocations"]], [567, 92, 23])
        self.assertTrue(r["each_symbol_one_destination"])
        self.assertTrue(r["distinct_symbols_distinct_destinations"])
        drops = sorted(v[0] for k, v in r["symbol_to_target"].items() if "drop_in_place" in k)
        self.assertEqual(drops, ["0x3d57b80", "0x44e0810", "0x46ec470"])

    def test_flipped_object_byte_detected(self):
        obj = json.loads(PACKET.joinpath("object.json").read_text())["object"]
        code = bytearray.fromhex(obj["hex"])
        code[0x40] ^= 1
        r = qualify.compare(self.image, dict(obj, hex=code.hex()))
        self.assertEqual(r["unmasked_unequal_offsets"], [0x40])

    def test_merged_drop_copies_detected(self):
        obj = json.loads(PACKET.joinpath("object.json").read_text())["object"]
        rows = [dict(x) for x in obj["relocations"]]
        names = sorted(set(x["object_symbol"] for x in rows if "drop_in_place" in x["object_symbol"]))
        for x in rows:
            if "drop_in_place" in x["object_symbol"]:
                x["object_symbol"] = names[0]
        r = qualify.compare(self.image, dict(obj, relocations=rows))
        self.assertFalse(r["each_symbol_one_destination"])

    def test_truncated_build_rejected(self):
        with self.assertRaises(ValueError):
            packet.facts(self.image, self.built + bytes([0x0F]))


if __name__ == "__main__":
    unittest.main()
