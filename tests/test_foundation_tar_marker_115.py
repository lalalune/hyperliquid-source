"""Static controls beneath the authenticated image check for #3906."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-tar-marker"
V = runpy.run_path(str(PACKET / "verify.py"))


class TarMarker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["load_image"]()
        cls.image.blob = bytearray(cls.image.blob)
        cls.source = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.row, = json.loads((PACKET / "records.json").read_bytes())["records"]

    def test_entire_window(self):
        target, result = V["check"](self.image, self.source, self.row["relocations"])
        self.assertEqual(self.row["comparison"], result)
        self.assertEqual(self.row["target_hex"], target.hex())
        self.assertEqual(V["sha"](self.source), self.row["source_body_sha256"])
        self.assertEqual((len(target), result["raw_equal_bytes"], result["equal_non_relocation_bytes"]),
                         (167, 128, 127))

    def test_displacements_and_unmasked_bytes(self):
        # Even a bit change inside one of the ten masked fields alters a checked edge.
        for va in range(V["START"], V["END"]):
            self.reject_mutation(va)

    def test_data_and_format(self):
        for va in (0x7d2298, 0x648b940, 0x43aa86, 0x63fc118, 0x63fc11c):
            self.reject_mutation(va)

    def reject_mutation(self, va):
        i = self.image.offset(va)
        self.image.blob[i] ^= 1
        try:
            with self.subTest(va=hex(va)), self.assertRaises(ValueError):
                V["check"](self.image, self.source, self.row["relocations"])
        finally:
            self.image.blob[i] ^= 1

    def test_addend_and_extent(self):
        first, *rest = self.row["relocations"]
        with self.assertRaisesRegex(ValueError, "relative addend"):
            V["check"](self.image, self.source, [dict(first, addend=0), *rest])
        with self.assertRaisesRegex(ValueError, "extent"):
            V["check"](self.image, self.source[:-1], self.row["relocations"])
