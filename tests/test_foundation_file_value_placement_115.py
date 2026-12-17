"""RE-001 #3906. Relocate a freshly verified selector without consulting its code."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-foundation-file-value-placement"
V = runpy.run_path(str(PACKET / "verify.py"))


class FileValuePlacementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["prev"]["v"]["load_image"]()
        cls.image.blob = bytearray(cls.image.blob)
        cls.source = bytes.fromhex((V["OLD"] / "rebuilt.hex").read_text())[:174]
        cls.fields = json.loads((V["OLD"] / "records.json").read_bytes())["records"][0]["relocations"]

    def test_exact_record(self):
        placed, report = V["verify"](self.image)
        self.assertEqual(report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(placed, bytes.fromhex((PACKET / "placed.hex").read_text()))
        self.assertEqual(sum(a == b for a, b in zip(self.source, placed, strict=True)), 153)

    def test_placement_without_selector_bytes(self):
        offset = self.image.offset(V["START"])
        selection = slice(offset, offset+174)
        saved = self.image.blob[selection]
        try:
            self.image.blob[selection] = bytes(174)
            placed, fields = V["place"](self.image, self.source, self.fields)
            self.assertEqual(placed, saved)
            self.assertEqual(len(fields), 6)
            with self.assertRaisesRegex(ValueError, "placed selector"):
                V["verify"](self.image)
        finally:
            self.image.blob[selection] = saved

    def test_redirect_peer_operands(self):
        for pc, opcode, role in V["USES"]:
            for index in (0, len(opcode)):
                pos = self.image.offset(pc + index)
                self.image.blob[pos] ^= 1
                try:
                    with self.subTest(role=role, index=index), self.assertRaises(ValueError):
                        V["verify"](self.image)
                finally:
                    self.image.blob[pos] ^= 1

    def test_invalid_source(self):
        first, *rest = self.fields
        for change in (dict(addend=-3), dict(kind=9), dict(offset=-1), dict(offset=1)):
            with self.assertRaises(ValueError):
                V["place"](self.image, self.source, [dict(first, **change), *rest])
        with self.assertRaises(ValueError):
            V["place"](self.image, self.source, rest)
        with self.assertRaisesRegex(ValueError, "extent"):
            V["place"](self.image, self.source[:-1], self.fields)
