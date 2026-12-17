"""Issue #3906. Offline API route comparisons and independent formatter placement."""
from copy import copy, deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-foundation-api-url"
V = runpy.run_path(str(PACKET / "verify.py"))
PLACE = runpy.run_path(str(PACKET / "place.py"))["place"]


class ApiRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["load_image"]()
        cls.report = json.loads((PACKET / "records.json").read_bytes())
        cls.raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.placed = bytes.fromhex((PACKET / "placed.hex").read_text())
        cls.inputs = json.loads((PACKET / "placement.json").read_bytes())

    def test_complete_bodies_and_bindings(self):
        self.assertEqual(self.report["target_sha256"], V["SHA256"])
        self.assertEqual(len(self.raw), 1376)
        for row, start in zip(self.report["records"], V["METHODS"], strict=True):
            self.assertEqual(self.image.exact_fde(start), (row["start"], row["end"]))
            pos, size = row["source_offset"], row["source_size"]
            body = self.raw[pos:pos + size]
            target = V["read"](self.image, start, row["end"] - start)
            self.assertEqual(target.hex(), row["target_hex"])
            self.assertEqual(V["cal"]["sha"](body), row["source_body_sha256"])
            compare = V["cal"]["compare"]
            self.assertEqual(compare(body, target, row["relocations"]), row["comparison"])
            self.assertTrue(row["comparison"]["relocation_qualified"])
            damaged = bytearray(body)
            damaged[0] ^= 1
            self.assertFalse(compare(damaged, target, row["relocations"])["relocation_qualified"])
            for field, link in zip(row["relocations"], row["bindings"], strict=True):
                offset = field["offset"]
                self.assertEqual(offset, link["offset"])
                self.assertEqual(V["cal"]["disp"](self.image, start + offset), link["destination"])

    def test_placement_without_formatter_instructions(self):
        image = copy(self.image)
        image.blob = bytearray(self.image.blob)
        expected = b""
        for addr, size in [(V["DISPLAY"], 129), (V["SOCKET"], 29)]:
            pos = image.offset(addr)
            expected += image.blob[pos:pos + size]
            image.blob[pos:pos + size] = bytes(size)
        args = self.raw[1036:1165], self.raw[1165:1194]
        self.assertEqual(len(self.placed), 158)
        self.assertEqual(self.placed, expected)
        self.assertEqual(PLACE(image, self.inputs, *args), expected)
        changed = deepcopy(self.inputs)
        changed["arms"][2] += 1
        with self.assertRaises(ValueError):
            PLACE(image, changed, *args)
        swapped = deepcopy(self.inputs)
        a, b = swapped["calls"]
        a[1], b[1] = b[1], a[1]
        self.assertNotEqual(PLACE(image, swapped, *args), expected)
        bad = bytearray(args[0])
        bad[self.inputs["jump"]] ^= 1
        with self.assertRaisesRegex(ValueError, "nonzero RELA"):
            PLACE(image, self.inputs, bad, args[1])
