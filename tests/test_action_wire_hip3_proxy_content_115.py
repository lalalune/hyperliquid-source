"""RE-005 #3912. Target-backed regression tests for the buffered HIP-3 proxy."""
import json
from pathlib import Path
import runpy
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-hip3-proxy-content"
proof = runpy.run_path(str(PACKET / "check.py"))
sys.path.insert(0, str(ROOT / "tools"))
from action_wire_signing_digest_115 import SHA256, load_image
from byte_progress import compare, digest


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


class ProxyContent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "comparison.json").read_bytes())
        cls.source = (PACKET / "bodies.bin").read_bytes()
        cls.image = load_image()

    def read(self, va, count):
        pos = self.image.offset(va)
        return self.image.blob[pos:pos+count]

    def test_whole_functions(self):
        self.assertEqual(self.doc["target_sha256"], SHA256)
        self.assertEqual([r["start"] for r in self.doc["records"]], list(proof["CASES"]))
        self.assertEqual(len(self.source), 3370)
        for row, raw in zip(self.doc["records"], [1424, 1504], strict=True):
            a, end = self.image.exact_fde(row["start"])
            self.assertEqual(end, row["end"])
            target = self.read(a, end-a)
            body = self.source[row["source_offset"]:][:end-a]
            self.assertEqual(digest(body), row["source_body_sha256"])
            self.assertEqual(digest(target), row["target_body_sha256"])
            result = compare(body, target, row["relocations"])
            self.assertEqual(result, row["result"])
            self.assertEqual(result["raw_equal_bytes"], raw)
            self.assertEqual(result["non_relocation_bytes"], len(body)-224)
            self.assertTrue(result["relocation_qualified"])
            for index in row["refers"][0][1]:
                self.assertFalse(compare(flip(body, index), target, row["relocations"])["relocation_qualified"])

    def test_all_displacements_even_under_mask(self):
        for row in self.doc["records"]:
            a = row["start"]
            target = self.read(a, row["end"]-a)
            proof["operands"](row, target)
            for field in row["relocations"]:
                for i in range(field["offset"], field["offset"] + 4):
                    with self.subTest(start=a, byte=i), self.assertRaises(AssertionError):
                        proof["operands"](row, flip(target, i))

    def test_field_writers_and_dispatch(self):
        for row in self.doc["records"]:
            a = row["start"]
            table = proof["CASES"][a][-1]
            offsets = [table + delta - a for delta in struct.unpack("<7i", self.read(table, 28))]
            self.assertEqual(row["refers"][0], ["table", offsets])
            assets, _, _, destination, amount = proof["WRITERS"][a]
            writers = [v for v, (_, name) in zip(row["operands"], row["refers"], strict=True)
                       if isinstance(name, str) and name.endswith("15serialize_field")]
            self.assertEqual(writers, [assets, destination, amount])
            for va, wrappers in [(assets, (b"UnvalidatedCollection", b"UnvalidatedVec")),
                                 (destination, (b"Address", b"User")),
                                 (amount, (b"DecimalString", b"Unvalidated"))]:
                _, end = self.image.exact_fde(va)
                text = self.read(va, end-va)
                info = self.doc["helpers"][hex(va)]
                source = bytes.fromhex(info["body"])
                self.assertTrue(compare(source, text, info["fields"])["relocation_qualified"])
                self.assertFalse(compare(flip(source, 0), text, info["fields"])["relocation_qualified"])
                at = [r["offset"] for r in info["fields"] if r["kind"] == 2]
                for off, expected in zip(at, wrappers, strict=True):
                    dest = va + off + 4 + struct.unpack_from("<i", text, off)[0]
                    self.assertEqual(self.read(dest, len(expected)), expected)
