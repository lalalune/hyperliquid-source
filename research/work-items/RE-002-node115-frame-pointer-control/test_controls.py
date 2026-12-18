#!/usr/bin/env python3
"""Focused comparator controls; these do not compile or execute the captured node."""

import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("frame_control", PACKET / "verify.py")
CONTROL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTROL)


class FramePointerControls(unittest.TestCase):
    def setUp(self):
        self.source = bytes.fromhex(CONTROL.NO_HEX)
        self.target = bytes.fromhex(CONTROL.TARGET_HEX)
        self.relocations = [{"offset": 16, "width": 4, "kind": 2, "addend": -4}]

    def test_no_flag_matches_only_with_bounded_pc32_mask(self):
        score = CONTROL.compare(self.source, self.target, self.relocations)
        self.assertEqual(score["bytes"], 21)
        self.assertEqual(score["raw_equal_bytes"], 17)
        self.assertEqual(score["equal_non_relocation_bytes"], 17)
        self.assertFalse(score["raw_equal"])
        self.assertTrue(score["relocation_qualified"])

    def test_discriminant_corruption_is_rejected(self):
        corrupted = bytearray(self.source)
        corrupted[8] ^= 1
        score = CONTROL.compare(bytes(corrupted), self.target, self.relocations)
        self.assertFalse(score["relocation_qualified"])
        self.assertEqual(score["non_relocation_difference_offsets"], [8])

    def test_relocation_mask_does_not_cover_instructions(self):
        masked = bytearray(self.source)
        masked[16:20] = b"\x11\x22\x33\x44"
        score = CONTROL.compare(bytes(masked), self.target, self.relocations)
        self.assertTrue(score["relocation_qualified"])
        self.assertEqual(score["raw_difference_offsets"], [16, 17, 18, 19])
        self.assertEqual(score["non_relocation_difference_offsets"], [])

    def test_forced_yes_has_complete_extent_mismatch(self):
        forced = bytes.fromhex(CONTROL.YES_HEX)
        self.assertEqual(len(self.target), 21)
        self.assertEqual(len(forced), 26)
        self.assertEqual(forced[:4], b"\x55\x48\x89\xe5")
        self.assertEqual(forced[-2:], b"\x5d\xc3")
        with self.assertRaisesRegex(ValueError, "Unequal/empty comparison extent"):
            CONTROL.compare(forced, self.target,
                            [{"offset": 20, "width": 4, "kind": 2, "addend": -4}])


if __name__ == "__main__":
    unittest.main()
