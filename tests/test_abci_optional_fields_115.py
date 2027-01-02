"""RE-009 #3923. Replay unplaced field bodies, bindings and controls without Rust."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-optional-fields"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections


def sha(data):
    return hashlib.sha256(data).hexdigest()


class OptionalFields(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        cls.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if sha(cls.image) != doc["target_sha256"]:
            raise ValueError("node digest")
        cls.sections = [s for s in sections(cls.image) if s["flags"] & 2]
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.rows = doc["records"]
        cls.controls = doc["controls"]

    def read(self, addr, size):
        sec, = [s for s in self.sections if 0 <= addr-s["address"] <= s["size"]-size]
        start = sec["offset"] + addr - sec["address"]
        return self.image[start:start+size]

    def bodies(self, row):
        start = row["start"]
        size = row["end"] - start
        pos = row["source_offset"]
        return self.blob[pos:pos+size], self.read(start, size)

    def test_compiler_and_target_hashes(self):
        self.assertEqual([r["start"] for r in self.rows], [0x226a6d0, 0x4199910, 0x4215940])
        shard = json.loads((ROOT / "research/byte-windows/abci-optional-fields.json").read_text(encoding='utf-8'))
        self.assertEqual([x["start"] for x in shard["windows"]], [0x226a6d0, 0x4199910])
        for i, row in enumerate(self.rows):
            src, dst = self.bodies(row)
            self.assertEqual(sha(src), row["source_body_sha256"])
            self.assertEqual(sha(dst), row["target_body_sha256"])
            self.assertEqual(compare(src, dst, row["relocations"]), row["comparison"])
            self.assertTrue(row["comparison"]["relocation_qualified"])
            self.assertEqual(row["target_frame"]["lsda"], row["source_frame"]["lsda"])
            if i < 2:
                orig = shard["windows"][i]
                while orig["source"]["body_sha256"] != sha(src) and "prior_candidate" in orig:
                    orig = orig["prior_candidate"]
                self.assertEqual(orig["source"]["body_sha256"], sha(src))
                self.assertEqual(orig["relocations"]["pointer"],
                                 ["records", i, "relocations"])
                self.assertEqual(row["parent"]["container"]["field_offset"], 160)

    def test_destinations_survive_direct_readback(self):
        for row in self.rows:
            src, dst = self.bodies(row)
            placed = bytearray(src)
            for field, edge in zip(row["relocations"], row["bindings"], strict=True):
                pos = field["offset"]
                dest = int(edge["destination"], 16)
                self.assertEqual(struct.unpack_from("<i", dst, pos)[0] + pos + 4 + row["start"], dest)
                self.assertEqual((field["width"], field["addend"]), (4, -4))
                struct.pack_into("<i", placed, pos, dest - row["start"] - pos - 4)
                if field["kind"] == 2:
                    literal = edge["literal"].encode()
                    self.assertEqual(self.read(dest, len(literal)), literal)
            self.assertEqual(placed, dst)
            parent = row["parent"]
            self.assertEqual(self.read(int(parent["key_address"],16), len(parent["key"])),
                             parent["key"].encode())
            site = int(parent["site"],16)
            self.assertEqual(site + 5 + struct.unpack("<i", self.read(site+1,4))[0], row["start"])

    def test_misdirected_call_and_guard(self):
        a, b, trigger = self.rows
        src, dst = self.bodies(a)
        pos = a["relocations"][1]["offset"]
        wrong = bytearray(dst)
        other = int(b["bindings"][1]["destination"], 16)
        struct.pack_into("<i", wrong, pos, other - a["start"] - pos - 4)
        self.assertTrue(compare(src, wrong, a["relocations"])["relocation_qualified"])
        self.assertNotEqual(other, int(a["bindings"][1]["destination"], 16))
        self.assertNotEqual(wrong, dst)
        self.assertEqual(self.controls["i"]["length"], 170)
        self.assertEqual(self.controls["trigger"]["comparison"]["non_relocation_difference_offsets"],
                         [282, 283])
        src, dst = self.bodies(trigger)
        wrong = bytearray(dst)
        wrong[282] ^= 1
        self.assertFalse(compare(src, wrong, trigger["relocations"])["relocation_qualified"])
        with self.assertRaises(ValueError):
            compare(src[:-1], dst, trigger["relocations"])
