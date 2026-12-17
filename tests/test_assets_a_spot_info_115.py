"""Static regression and corruption checks for the #115 SpotInfo byte visitor."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3908-a-spot-info"
SPEC = importlib.util.spec_from_file_location("assets_a_spot_info", PACKET / "verify.py")
spot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(spot)


class SpotInfo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.meta = json.loads((PACKET / "records.json").read_text())
        cls.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.body = (PACKET / "body.bin").read_bytes()
        cls.native = spot.Image(cls.data).read(spot.VA, 309)
        cls.rows = cls.meta["built"]["relocations"]

    def test_fde_and_raw_comparison(self):
        result = spot.audit(self.data, self.body, self.meta["built"])
        self.assertEqual(self.meta, result)
        self.assertEqual(result["comparison"]["raw_equal_bytes"], 282)
        self.assertEqual(result["comparison"]["non_relocation_difference_offsets"], [])

    def test_reject_redirects_even_if_relocation_qualified(self):
        for offset in spot.OFFSETS:
            with self.subTest(offset=offset):
                native = bytearray(self.native)
                native[offset] ^= 1
                self.assertTrue(spot.compare(self.body, native, self.rows)["relocation_qualified"])
                with self.assertRaisesRegex(ValueError, "displacement"):
                    spot.check_body(self.body, native, self.rows)

    def test_extent_instructions_and_relocation_table(self):
        with self.assertRaisesRegex(ValueError, "extent"):
            spot.check_body(self.body[:-1], self.native, self.rows)
        with self.assertRaisesRegex(ValueError, "object relocations"):
            spot.check_body(self.body, self.native, self.rows[:-1])
        for offset in (0, 103, 135, 245):
            body = bytearray(self.body)
            body[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "non-relocation mismatch"):
                spot.check_body(body, self.native, self.rows)

    def test_specializations_and_data(self):
        image = spot.Image(bytearray(self.data))
        for va in (0x7937F0, 0x7D9F64, 0x7BD294, 0x44A7FF, 0x44F07A, 0x64624D8 - 8192,
                   0x6473F98 - 8192):
            with self.subTest(file_offset=hex(va)):
                image.data[va] ^= 1
                with self.assertRaises(ValueError):
                    spot.bindings(image, spot.VA, True)
                image.data[va] ^= 1
        for va in (0x64624E8, 0x64DF520):
            image.rel[va] ^= 1
            with self.assertRaisesRegex(ValueError, "dynamic slots"):
                spot.bindings(image, spot.VA, True)
            image.rel[va] ^= 1
