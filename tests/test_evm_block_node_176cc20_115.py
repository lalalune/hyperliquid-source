import importlib.util
import json
import struct
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-block-node-176cc20"
spec = importlib.util.spec_from_file_location("evm_block_node_176cc20", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
qspec = importlib.util.spec_from_file_location("evm_block_node_176cc20_qualify", PACKET / "qualify.py")
qualify = importlib.util.module_from_spec(qspec)
qspec.loader.exec_module(qualify)

UNITS = {
    "blocknode": dict(start=0x176CC20, size=605, relocs=12, raw=561,
                      calls=["0x176ef00", "0x176eca0", "0x176bde0", "0x176c350", "0x63f0a50"]),
    "txnode": dict(start=0x176EF00, size=427, relocs=11, raw=385,
                   calls=["0x1769c30", "0x1769c30", "0x176feb0", "0x1769c30", "0x63f0a50"]),
    "blockdrop": dict(start=0x176BF90, size=80, relocs=4, raw=64, calls=["0x176bde0", "0x63f0a50"]),
    "hashinit": dict(start=0x176ECF0, size=65, relocs=1, raw=61, calls=[]),
}


class EvmBlockNode176cc20Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.bodies = packet.committed()
        cls.facts = packet.facts(cls.image, cls.bodies)
        cls.obj = json.loads((PACKET / "object.json").read_text())["object"]

    def test_linked_shape_equal(self):
        for key, u in UNITS.items():
            f = self.facts[key]
            self.assertEqual(f["target"]["size"], u["size"])
            self.assertEqual(f["built_size"], u["size"])
            self.assertEqual(f["shape_diff_lines"], 0, key)
            self.assertEqual(f["target_call_destinations"], u["calls"])
        self.assertEqual(self.facts["txnode"]["callers"], ["0x176cc98"])
        self.assertEqual(self.facts["blocknode"]["callers"], [])

    def test_relocation_qualified(self):
        for key, u in UNITS.items():
            r = qualify.compare(self.image, u["start"], self.obj[key])
            self.assertEqual(r["target"]["size"], u["size"])
            self.assertEqual(r["unmasked_unequal_offsets"], [], key)
            self.assertEqual(r["relocations"], u["relocs"])
            self.assertEqual(r["masked_bytes"], 4 * u["relocs"])
            self.assertEqual(r["raw_equal_bytes"], u["raw"])
            self.assertEqual((r["data_literals_checked"], r["data_literals_unequal"]), (0, 0))
            self.assertTrue(r["each_symbol_one_destination"])
            self.assertTrue(r["distinct_symbols_distinct_destinations"])
            self.assertEqual((PACKET / ("object-%s.bin" % key)).read_bytes(), bytes.fromhex(self.obj[key]["hex"]))

    def test_destinations(self):
        r = qualify.compare(self.image, 0x176CC20, self.obj["blocknode"])
        dests = {d for v in r["symbol_to_target"].values() for d in v}
        self.assertLessEqual({"0x176ef00", "0x176eca0", "0x176bde0", "0x176c350"}, dests)
        r = qualify.compare(self.image, 0x176EF00, self.obj["txnode"])
        dests = {d for v in r["symbol_to_target"].values() for d in v}
        self.assertLessEqual({"0x64e22b8", "0x1769c30", "0x176feb0"}, dests)

    def test_got_slots(self):
        rel = [s for s in self.image.sections if s["name"] == ".rela.dyn"][0]
        data = self.image.data[rel["offset"]:rel["offset"] + rel["size"]]
        rows = [struct.unpack_from("<QQq", data, at) for at in range(0, len(data), 24)]
        hits = [(off, add) for off, info, add in rows if info & 0xFFFFFFFF == 8 and add in (0x176CC20, 0x176D6C0)]
        self.assertEqual(sorted(hits), [(0x64E22B8, 0x176D6C0), (0x64E22D8, 0x176CC20)])

    def test_flipped_byte_rejected(self):
        for key, u in UNITS.items():
            obj = dict(self.obj[key])
            body = bytearray.fromhex(obj["hex"])
            body[0] ^= 1
            obj["hex"] = body.hex()
            self.assertEqual(qualify.compare(self.image, u["start"], obj)["unmasked_unequal_offsets"], [0])

    def test_wrong_body_rejected(self):
        with self.assertRaises(ValueError):
            packet.facts(self.image, dict(self.bodies, blocknode=self.bodies["blocknode"][:-1]))


if __name__ == "__main__":
    unittest.main()
