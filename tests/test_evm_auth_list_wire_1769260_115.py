import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-auth-list-wire-1769260"
spec = importlib.util.spec_from_file_location("evm_auth_wire_1769260", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
qspec = importlib.util.spec_from_file_location("evm_auth_wire_1769260_qualify", PACKET / "qualify.py")
qualify = importlib.util.module_from_spec(qspec)
qspec.loader.exec_module(qualify)

START, SIZE, RELOCS, RAW_EQUAL = 0x1769260, 452, 9, 417
LOCATION_FILE = b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-eip7702/src/auth_list.rs"


class EvmAuthListWire1769260Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.bodies = packet.committed()
        cls.facts = packet.facts(cls.image, cls.bodies)
        cls.obj = json.loads((PACKET / "object.json").read_text(encoding='utf-8'))["object"]["authwire"]

    def test_linked_shape_equal(self):
        f = self.facts["authwire"]
        self.assertEqual(f["target"]["size"], SIZE)
        self.assertEqual(f["built_size"], SIZE)
        self.assertEqual(f["shape_diff_lines"], 0)
        self.assertEqual(f["target_call_destinations"], ["0x63f0a50"])
        self.assertEqual(sorted(f["callers"]), ["0x176a5b7", "0x176b52b"])

    def test_relocation_qualified(self):
        r = qualify.compare(self.image, START, self.obj)
        self.assertEqual(r["target"]["size"], SIZE)
        self.assertEqual(r["unmasked_unequal_offsets"], [])
        self.assertEqual(r["relocations"], RELOCS)
        self.assertEqual(r["masked_bytes"], 4 * RELOCS)
        self.assertEqual(r["raw_equal_bytes"], RAW_EQUAL)
        self.assertEqual((r["data_literals_checked"], r["data_literals_unequal"]), (3, 0))
        self.assertTrue(r["each_symbol_one_destination"])
        self.assertTrue(r["distinct_symbols_distinct_destinations"])
        self.assertEqual((PACKET / "object-authwire.bin").read_bytes(), bytes.fromhex(self.obj["hex"]))

    def test_panic_location_is_vendored_alloy_eip7702_line_155(self):
        import struct
        r = qualify.compare(self.image, START, self.obj)
        loc = [int(va, 16) for va, data in r["data_literals"] if len(data) == 48][0]
        rel = [s for s in self.image.sections if s["name"] == ".rela.dyn"][0]
        data = self.image.data[rel["offset"]:rel["offset"] + rel["size"]]
        rows = {off: add for off, info, add in (struct.unpack_from("<QQq", data, at) for at in range(0, len(data), 24))
                if info & 0xFFFFFFFF == 8}
        length, line, col = struct.unpack_from("<QII", self.image.read(loc + 8, 16))
        self.assertEqual((length, line, col), (len(LOCATION_FILE), 155, 23))
        self.assertEqual(self.image.read(rows[loc], length), LOCATION_FILE)

    def test_message_literal(self):
        r = qualify.compare(self.image, START, self.obj)
        self.assertIn(b"Uint conversion error".hex(), [d for _, d in r["data_literals"]])

    def test_flipped_byte_rejected(self):
        obj = dict(self.obj)
        body = bytearray.fromhex(obj["hex"])
        body[0] ^= 1
        obj["hex"] = body.hex()
        self.assertEqual(qualify.compare(self.image, START, obj)["unmasked_unequal_offsets"], [0])

    def test_wrong_body_rejected(self):
        with self.assertRaises(ValueError):
            packet.facts(self.image, {"authwire": self.bodies["authwire"][:-1]})


if __name__ == "__main__":
    unittest.main()
