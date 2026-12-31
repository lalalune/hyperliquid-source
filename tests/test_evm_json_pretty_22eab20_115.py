import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-json-pretty-22eab20"
spec = importlib.util.spec_from_file_location("evm_json_pretty_22eab20", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
qspec = importlib.util.spec_from_file_location("evm_json_pretty_22eab20_qualify", PACKET / "qualify.py")
qualify = importlib.util.module_from_spec(qspec)
qspec.loader.exec_module(qualify)

EXPECT = {"native": (0x22EAB20, 453, 15, 3), "erc20": (0x22EA830, 746, 25, 6)}


class EvmJsonPretty22eab20Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.bodies = packet.committed()
        cls.facts = packet.facts(cls.image, cls.bodies)
        cls.obj = json.loads((PACKET / "object.json").read_text())["object"]

    def test_linked_shape_equal(self):
        for key, (_, size, _, _) in EXPECT.items():
            f = self.facts[key]
            self.assertEqual(f["target"]["size"], size)
            self.assertEqual(f["built_size"], size)
            self.assertEqual(f["shape_diff_lines"], 0)
        self.assertEqual(self.facts["native"]["callers"], ["0x25aadef"])
        self.assertEqual(self.facts["native"]["target_call_destinations"][4], "0x232b070")

    def test_relocation_qualified(self):
        for key, (start, size, relocs, literals) in EXPECT.items():
            r = qualify.compare(self.image, start, self.obj[key])
            self.assertEqual(r["target"]["size"], size)
            self.assertEqual(r["unmasked_unequal_offsets"], [])
            self.assertEqual(r["relocations"], relocs)
            self.assertEqual(r["masked_bytes"], 4 * relocs)
            self.assertEqual(r["raw_equal_bytes"], {"native": 401, "erc20": 661}[key])
            self.assertEqual((r["data_literals_checked"], r["data_literals_unequal"]), (literals, 0))
            self.assertTrue(r["each_symbol_one_destination"])
            self.assertTrue(r["distinct_symbols_distinct_destinations"])
            self.assertEqual((PACKET / ("object-%s.bin" % key)).read_bytes(), bytes.fromhex(self.obj[key]["hex"]))

    def test_location_names_vendored_serde_json(self):
        loc = qualify.location_file(packet.TARGET.read_bytes())
        self.assertEqual(loc["file"], "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs")
        self.assertEqual((loc["line"], loc["column"]), (2022, 9))
        self.assertEqual(packet.SERDE_JSON_PATH + "/src/ser.rs", loc["file"])

    def test_flipped_byte_rejected(self):
        obj = dict(self.obj["native"])
        body = bytearray.fromhex(obj["hex"])
        body[0] ^= 1
        obj["hex"] = body.hex()
        r = qualify.compare(self.image, 0x22EAB20, obj)
        self.assertEqual(r["unmasked_unequal_offsets"], [0])

    def test_wrong_literal_rejected(self):
        obj = json.loads(json.dumps(self.obj["native"], sort_keys=True))
        row = next(x for x in obj["relocations"] if "data" in x)
        row["data"] = "00" + row["data"][2:]
        self.assertEqual(qualify.compare(self.image, 0x22EAB20, obj)["data_literals_unequal"], 1)

    def test_wrong_body_rejected(self):
        broken = dict(self.bodies)
        broken["native"] = self.bodies["native"][:-1]
        with self.assertRaises(ValueError):
            packet.facts(self.image, broken)

    def test_wrong_target_digest_rejected(self):
        with self.assertRaises(ValueError):
            packet.Image(packet.TARGET.read_bytes()[:4096])


if __name__ == "__main__":
    unittest.main()
