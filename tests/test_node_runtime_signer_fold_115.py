"""Check node #115 signer history traversal, helper selection and placement."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-signer-fold-placement"


class SignerFoldPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "verify.py"))
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.body = (cls.v["PR"] / "bodies.bin").read_bytes()
        cls.placed = (PACKET / "placed.bin").read_bytes()

    def test_real_set_and_two_rebuilds(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("Raw equal 378 before placement, 387 after", result.stdout)
        self.assertEqual(len(self.doc["tests"]), 8)

    def test_only_three_operands_change(self):
        before = self.doc["before"]
        self.assertEqual(before["equal_non_relocation_bytes"], 375)
        fields = self.doc["fields"]
        self.assertEqual([f["destination"] for f in fields], [0x64E8D08, 0x543D2B0, 0x514E680])
        self.assertEqual(self.v["place"](self.body, fields), self.placed)
        allowed = {o + i for o in (91, 182, 276) for i in range(4)}
        changed = {i for i, (a, b) in enumerate(zip(self.body, self.placed, strict=True)) if a != b}
        self.assertEqual(len(changed), 9)
        self.assertTrue(changed <= allowed)

    def test_corrupted_inputs(self):
        fields = self.doc["fields"]
        place = self.v["place"]
        for invalid in (fields[:-1], fields[::-1], [dict(fields[0], addend=0), *fields[1:]]):
            with self.assertRaises(ValueError):
                place(self.body, invalid)
        with self.assertRaises(ValueError):
            place(self.body[:-1], fields)
        for f in fields:
            body = bytearray(self.body)
            body[f["offset"]] = 1
            with self.assertRaises(ValueError):
                place(body, fields)
