import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-block-wire-176b890"
spec = importlib.util.spec_from_file_location("evm_block_wire_176b890", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
qspec = importlib.util.spec_from_file_location("evm_block_wire_176b890_qualify", PACKET / "qualify.py")
qualify = importlib.util.module_from_spec(qspec)
qspec.loader.exec_module(qualify)

START, SIZE, RELOCS, RAW_EQUAL = 0x176B890, 463, 9, 433


class EvmBlockWire176b890Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.bodies = packet.committed()
        cls.facts = packet.facts(cls.image, cls.bodies)
        cls.obj = json.loads((PACKET / "object.json").read_text(encoding='utf-8'))["object"]["blockwire"]

    def test_linked_shape_equal(self):
        f = self.facts["blockwire"]
        self.assertEqual(f["target"]["size"], SIZE)
        self.assertEqual(f["built_size"], SIZE)
        self.assertEqual(f["shape_diff_lines"], 0)
        self.assertEqual(f["target_call_destinations"], ["0x1768fe0", "0x176eca0", "0x176bf90", "0x176c350", "0x63f0a50"])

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
        self.assertEqual((PACKET / "object-blockwire.bin").read_bytes(), bytes.fromhex(self.obj["hex"]))

    def test_callees(self):
        r = qualify.compare(self.image, START, self.obj)
        dests = {d for v in r["symbol_to_target"].values() for d in v}
        for va in ("0x1768fe0", "0x176eca0", "0x176bf90", "0x176c350", "0x63f0a50"):
            self.assertIn(va, dests)

    def test_reached_through_got(self):
        import struct
        rel = [s for s in self.image.sections if s["name"] == ".rela.dyn"][0]
        data = self.image.data[rel["offset"]:rel["offset"] + rel["size"]]
        rows = [struct.unpack_from("<QQq", data, at) for at in range(0, len(data), 24)]
        hits = [(off, add) for off, info, add in rows if info & 0xFFFFFFFF == 8 and add == START]
        self.assertEqual(hits, [(0x64E22D0, START)])

    def test_flipped_byte_rejected(self):
        obj = dict(self.obj)
        body = bytearray.fromhex(obj["hex"])
        body[0] ^= 1
        obj["hex"] = body.hex()
        self.assertEqual(qualify.compare(self.image, START, obj)["unmasked_unequal_offsets"], [0])

    def test_wrong_body_rejected(self):
        with self.assertRaises(ValueError):
            packet.facts(self.image, {"blockwire": self.bodies["blockwire"][:-1]})


if __name__ == "__main__":
    unittest.main()
