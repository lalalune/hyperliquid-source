import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-reth115-json-22eb100"
spec = importlib.util.spec_from_file_location("evm_reth115_json_22eb100", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
qspec = importlib.util.spec_from_file_location("evm_reth115_json_22eb100_qualify", PACKET / "qualify.py")
qualify = importlib.util.module_from_spec(qspec)
qspec.loader.exec_module(qualify)

START, SIZE, RELOCS, LITERALS, RAW_EQUAL = 0x22EB100, 1153, 33, 6, 1042


class EvmReth115Json22eb100Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.bodies = packet.committed()
        cls.facts = packet.facts(cls.image, cls.bodies)
        cls.obj = json.loads((PACKET / "object.json").read_text())["object"]["reth115"]

    def test_linked_shape_equal(self):
        f = self.facts["reth115"]
        self.assertEqual(f["target"]["size"], SIZE)
        self.assertEqual(f["built_size"], SIZE)
        self.assertEqual(f["shape_diff_lines"], 0)
        self.assertEqual(f["callers"], ["0x25b4652", "0x29a645c"])

    def test_relocation_qualified(self):
        r = qualify.compare(self.image, START, self.obj)
        self.assertEqual(r["target"]["size"], SIZE)
        self.assertEqual(r["unmasked_unequal_offsets"], [])
        self.assertEqual(r["relocations"], RELOCS)
        self.assertEqual(r["masked_bytes"], 4 * RELOCS)
        self.assertEqual(r["raw_equal_bytes"], RAW_EQUAL)
        self.assertEqual((r["data_literals_checked"], r["data_literals_unequal"]), (LITERALS, 0))
        self.assertTrue(r["each_symbol_one_destination"])
        self.assertTrue(r["distinct_symbols_distinct_destinations"])
        self.assertEqual((PACKET / "object-reth115.bin").read_bytes(), bytes.fromhex(self.obj["hex"]))

    def test_keys_and_callees(self):
        r = qualify.compare(self.image, START, self.obj)
        literals = {bytes.fromhex(v) for _, v in r["data_literals"]}
        for key in (b"Reth115", b"header", b"body"):
            self.assertIn(key, literals)
        dests = {d for v in r["symbol_to_target"].values() for d in v}
        for va in ("0x2384b20", "0x64e22d0", "0x2336090", "0x23322f0", "0x23092e0", "0x2309250"):
            self.assertIn(va, dests)

    def test_flipped_byte_rejected(self):
        obj = dict(self.obj)
        body = bytearray.fromhex(obj["hex"])
        body[0] ^= 1
        obj["hex"] = body.hex()
        self.assertEqual(qualify.compare(self.image, START, obj)["unmasked_unequal_offsets"], [0])

    def test_wrong_literal_rejected(self):
        obj = json.loads(json.dumps(self.obj, sort_keys=True))
        row = next(x for x in obj["relocations"] if x.get("data") == b"Reth115".hex())
        row["data"] = b"Reth116".hex()
        self.assertEqual(qualify.compare(self.image, START, obj)["data_literals_unequal"], 1)

    def test_wrong_body_rejected(self):
        with self.assertRaises(ValueError):
            packet.facts(self.image, {"reth115": self.bodies["reth115"][:-1]})


if __name__ == "__main__":
    unittest.main()
