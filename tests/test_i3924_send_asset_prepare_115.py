"""RE-010 #3924: archived AgentSendAsset preparation copies against node #115."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-i3924-send-asset-prepare"
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, load_registry

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COPIES = {"central": (0x2c36330, 0x2c36762), "timed": (0x557cfa0, 0x557d3d2),
          "recording": (0x557d3e0, 0x557d812)}


class SendAssetPrepare(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image(expected=TARGET)
        cls.code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.rows = {r["name"]: r for r in json.loads((PACKET / "bindings.json").read_text())["records"]}

    def linked(self, start, end):
        at = self.image.offset(start)
        return self.image.blob[at:at + end - start]

    def body(self, row):
        return self.code[row["source_offset"]:row["source_offset"] + row["end"] - row["start"]]

    def test_extent_and_body(self):
        self.assertEqual(set(self.rows), set(COPIES))
        self.assertEqual(len(self.code), sum(e - s for s, e in COPIES.values()))
        for name, (start, end) in COPIES.items():
            row = self.rows[name]
            self.assertEqual(self.image.exact_fde(start), (start, end))
            self.assertEqual((row["start"], row["end"]), (start, end))
            linked = self.linked(start, end)
            self.assertEqual(hashlib.sha256(linked).hexdigest(), row["target_body_sha256"])
            self.assertEqual(hashlib.sha256(self.body(row)).hexdigest(), row["source_body_sha256"])
            metrics = compare(self.body(row), linked, row["relocations"])
            self.assertTrue(metrics["relocation_qualified"])
            self.assertEqual(metrics["non_relocation_bytes"], 1030)
            self.assertEqual(metrics["equal_non_relocation_bytes"], 1030)
            self.assertEqual(len(row["unwind_equal"]), 6)

    def test_single_bit_corruptions(self):
        for name, (start, end) in COPIES.items():
            row = self.rows[name]
            linked, body = self.linked(start, end), self.body(row)
            masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
            self.assertEqual(len(masked), 44)
            for at in sorted(set(range(len(linked))) - masked):
                changed = bytearray(linked)
                changed[at] ^= 1
                self.assertFalse(compare(body, bytes(changed), row["relocations"])["relocation_qualified"])

    def test_registered_windows(self):
        evidence = str((PACKET / "bindings.json").relative_to(ROOT))
        windows = load_registry(ROOT)["windows"]
        for start, end in COPIES.values():
            held = [w for w in windows if w["start"] <= start < w["end"]]
            self.assertEqual(len(held), 1)
            # A later packet may take the interval over; then this archive stays an audit input.
            if held[0].get("evidence") == evidence:
                self.assertEqual((held[0]["start"], held[0]["end"]), (start, end))
                self.assertEqual(held[0]["component"], "action-dispatch")

    def test_no_registry_crates(self):
        lock = (PACKET / "probe/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)


if __name__ == "__main__":
    unittest.main()
