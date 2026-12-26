"""Reject wrong #115 vote tracker call pairings and unmasked helper edits."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-vote-tracker-28b1ab0"


class VoteTracker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "verify.py"))
        uc = cls.v["uc"]
        data = (ROOT / uc.TARGET).read_bytes()
        if cls.v["digest"](data) != cls.v["SHA"]:
            raise ValueError("wrong target")
        cls.image = uc.Image(data)
        cls.objects = json.loads((PACKET / "objects.json").read_bytes())
        cls.expected = json.loads((PACKET / "records.json").read_bytes())

    def test_complete_comparison(self):
        result = self.v["report"](self.image, self.objects)
        self.assertEqual(self.expected, result)
        self.assertEqual((result["target_instructions"], result["probe_instructions"]), (1062, 1061))
        self.assertEqual(sum(h["equal_outside_fields"] for h in result["comparisons"].values()), 11)

    def test_aliased_call_and_wrong_import(self):
        objects = deepcopy(self.objects)
        fields = objects[1][1]
        direct = [f for f in fields if f[1] == 4]
        direct[1][3] = direct[0][3]
        with self.assertRaisesRegex(ValueError, "inconsistent mapping"):
            self.v["report"](self.image, objects)
        objects = deepcopy(self.objects)
        objects[1][1][0][3] = "memcpy"
        with self.assertRaisesRegex(ValueError, "GOT role"):
            self.v["report"](self.image, objects)

    def test_mutated_search_body_and_displaced_field(self):
        objects = deepcopy(self.objects)
        key = self.expected["names"]["0x24c6d60"]
        row = objects[2][key]
        code = bytearray.fromhex(row[0])
        code[-1] ^= 1
        row[0] = code.hex()
        result = self.v["report"](self.image, objects)
        comparison = result["comparisons"]["0x24c6d60"]
        self.assertFalse(comparison["equal_outside_fields"])
        self.assertEqual(comparison["first_unmasked_difference"], 310)
        objects[1][1][0][0] -= 1
        with self.assertRaisesRegex(ValueError, "unplaced displacement"):
            self.v["report"](self.image, objects)
