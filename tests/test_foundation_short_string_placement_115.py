"""Static #115 packer placement controls. No linked code executes."""
import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-short-string-placement"
v = runpy.run_path(str(PACKET / "verify.py"))


class ShortStringPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.links = v["relative_relocations"](cls.target)
        cls.report = json.loads((PACKET / "records.json").read_bytes())
        with tempfile.TemporaryDirectory() as d:
            obj = Path(d) / "pack.o"
            v["compile_object"](obj)
            cls.obj = obj.read_bytes()
            cls.meta = v["closure"]["metadata"](obj)

    def test_rebuild(self):
        report, placed = v["rebuild"](self.target, self.obj, self.meta)
        self.assertEqual(self.report, report)
        self.assertEqual(placed, bytes.fromhex((PACKET / "placed.hex").read_text()))
        self.assertEqual((69, 89), (report["raw_equal_bytes"], report["placed_equal_bytes"]))
        locations = [e for e in report["edges"] if "source_location" in e]
        self.assertEqual([e["source_location"] for e in locations],
                         [["base/src/short_string.rs", 52, c] for c in (9, 28)])

    def test_placement_without_target_instructions(self):
        image = bytearray(self.target)
        text, = (s for s in v["sections"](image) if s["name"] == ".text")
        offset = text["offset"] + v["PC"] - text["address"]
        image[offset:offset+89] = bytes(89)
        placed, _ = v["place"](self.obj, self.meta, image, self.links)
        self.assertEqual(placed.hex(), self.report["target_body"])

    def test_missing_and_ambiguous_destinations(self):
        for addr in [0x64E0FE0, 0x64DF620, 0x64DF870, 0x63FDC68, 0x63FDC80]:
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                v["place"](self.obj, self.meta, self.target, {**self.links, addr: 0})
        with self.assertRaises(ValueError):
            v["place"](self.obj, self.meta, self.target, {**self.links, 0x64DF620: v["PC"]})

    def test_wrong_addend(self):
        meta = copy.deepcopy(self.meta)
        fields, = (r["Relocs"] for r in meta["Relocations"] if len(r["Relocs"]) == 5)
        fields[0]["Relocation"]["Addend"] = -3
        with self.assertRaisesRegex(ValueError, "relocation field"):
            v["place"](self.obj, meta, self.target, self.links)

    def test_wrong_frame_addresses(self):
        raw = bytes.fromhex(self.report["source_fde"])
        for fde, cie in [(0xcb5d39, 0xca6ed8), (0xcb5d38, 0xca6ed9)]:
            self.assertNotEqual(v["place_frame"](raw, fde, cie).hex(), self.report["target_fde"])

    def test_padding_is_not_a_valid_frame_match(self):
        cie = bytes.fromhex(self.report["source_cie"])
        frame = bytes.fromhex(self.report["source_fde"])
        single = len(frame).to_bytes(4, "little") + frame[4:] + bytes(4)
        with self.assertRaisesRegex(ValueError, "FDE difference"):
            v["closure"]["compare_unwind"](cie, single, cie, frame)
