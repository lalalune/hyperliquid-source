"""RE-010 #3924: archived outcome deployer deactivation 0x2c5f650 against node #115."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-i3924-venue-deactivate"
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, load_registry

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2c5f650, 0x2c5fa7e


class VenueDeactivate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image(expected=TARGET)
        cls.code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        (cls.row,) = json.loads((PACKET / "bindings.json").read_text())["records"]
        at = cls.image.offset(START)
        cls.linked = cls.image.blob[at:at + END - START]

    def test_extent_and_body(self):
        self.assertEqual(self.image.exact_fde(START), (START, END))
        self.assertEqual((self.row["start"], self.row["end"]), (START, END))
        self.assertEqual(len(self.code), END - START)
        self.assertEqual(hashlib.sha256(self.linked).hexdigest(), self.row["target_body_sha256"])
        metrics = compare(self.code, self.linked, self.row["relocations"])
        self.assertTrue(metrics["relocation_qualified"])
        self.assertEqual(metrics["non_relocation_bytes"], 1026)
        self.assertEqual(metrics["equal_non_relocation_bytes"], 1026)

    def test_single_bit_corruptions(self):
        masked = {i for r in self.row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        self.assertEqual(len(masked), 44)
        for at in sorted(set(range(len(self.linked))) - masked):
            changed = bytearray(self.linked)
            changed[at] ^= 1
            self.assertFalse(compare(self.code, bytes(changed), self.row["relocations"])["relocation_qualified"])

    def test_registered_window(self):
        evidence = str((PACKET / "bindings.json").relative_to(ROOT))
        held = [w for w in load_registry(ROOT)["windows"] if w["start"] <= START < w["end"]]
        self.assertEqual(len(held), 1)
        # A later packet may take the interval over; then this archive stays an audit input.
        if held[0].get("evidence") == evidence:
            self.assertEqual((held[0]["start"], held[0]["end"]), (START, END))
            self.assertEqual(held[0]["component"], "action-dispatch")

    def test_no_registry_crates(self):
        lock = (PACKET / "probe/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)


if __name__ == "__main__":
    unittest.main()
