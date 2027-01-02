"""Independent, compiler-free ELF check of the trailingStop JSON writer."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

PACKET = ROOT / "research/work-items/RE-005-i3912-trailing-json"
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x46D4190, 0x46D4BFB


class TrailingJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = TARGET.read_bytes()
        cls.doc = json.loads((PACKET / "comparison.json").read_text(encoding='utf-8'))
        cls.row, = cls.doc["records"]
        cls.raw = (PACKET / "object.bin").read_bytes()
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.target = cls.data[START - 0x1000:END - 0x1000]

    def test_digest_frame_and_caller(self):
        self.assertEqual(sha256(self.data).hexdigest(), SHA)
        self.assertEqual(self.doc["target_sha256"], SHA)
        frame, = [f for f in eh_frame_records(self.data)[1] if f["start"] == START]
        self.assertEqual(frame, self.row["target_frame"])
        self.assertEqual(frame["end"], END)
        site = 0x36B1558
        opcode, disp = struct.unpack_from("<Bi", self.data, site - 0x1000)
        self.assertEqual((opcode, site + 5 + disp), (0xE8, START))
        self.assertEqual(sha256(self.target).hexdigest(), self.row["target_body_sha256"])

    def test_compiler_bytes_and_placement(self):
        rows = self.row["relocations"]
        self.assertEqual(Counter(r["kind"] for r in rows), {2: 13, 4: 41, 9: 7})
        self.assertEqual(compare(self.raw, self.target, rows), self.row["comparison"])
        self.assertEqual(self.row["comparison"]["equal_non_relocation_bytes"], 2423)
        self.assertEqual(self.row["comparison"]["raw_equal_bytes"], 2432)
        expected = self.doc["predictions"]["destinations"]
        self.assertEqual(len(expected), 25)
        placed = bytearray(self.raw)
        for r, plan in zip(rows, self.row["placements"], strict=True):
            k = r["offset"]
            self.assertEqual((plan["offset"], r["addend"], r["width"]), (k, -4, 4))
            self.assertEqual(placed[k:k + 4], bytes(4))
            address = int(expected[plan["role"]], 16)
            self.assertEqual(address, plan["destination"])
            struct.pack_into("<i", placed, k, address - (START + k + 4))
        self.assertEqual(placed, self.placed)
        self.assertEqual(placed, self.target)

    def test_controls(self):
        old = self.row["previous"]["registration"]["source"]
        body = (ROOT / old["path"]).read_bytes()
        self.assertEqual(sha256(body).hexdigest(), old["body_sha256"])
        self.assertEqual(compare(body, self.target, [])["raw_equal_bytes"], 1534)
        with self.assertRaises(ValueError):
            compare((PACKET / "pre.bin").read_bytes(), self.target, [])
        rows = self.row["relocations"]
        for k in (834, 1080, 1135, 1548, 1586, 2294):
            bad = bytearray(self.raw)
            bad[k] ^= 1
            self.assertFalse(compare(bad, self.target, rows)["relocation_qualified"])
        for row in rows:
            k = row["offset"]
            bad = bytearray(self.placed)
            bad[k] ^= 8
            self.assertFalse(compare(bad, self.target, [])["raw_equal"])


if __name__ == "__main__":
    unittest.main()
