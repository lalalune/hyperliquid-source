"""RE-010: archived comparison of the rand 0.8.5 shuffle instance 0x5a8a610 (16-byte elements)."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-rand-shuffle-16-5a8a610"
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, load_registry


class RandShuffle16(unittest.TestCase):
    def test_window(self):
        image = load_image(expected="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        code = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        records = json.loads((PACKET / "bindings.json").read_text(encoding='utf-8'))["records"]
        evidence = str((PACKET / "bindings.json").relative_to(ROOT))
        windows = [w for w in load_registry(ROOT)["windows"] if w.get("evidence") == evidence]
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(0x5A8A610, 0x5A8A610 + 619)])
        self.assertEqual(len(records), 1)
        row, window = records[0], windows[0]
        start, end = row["start"], row["end"]
        self.assertEqual(image.exact_fde(start), (start, end))
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        source = code[row["source_offset"]:][:end - start]
        self.assertEqual(len(code), 619)
        self.assertTrue(compare(source, linked, row["relocations"])["relocation_qualified"])
        masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        self.assertEqual(masked, {i for b in row["bindings"] for i in range(b["offset"], b["offset"] + 4)})
        self.assertEqual(len(row["relocations"]), 13)
        self.assertEqual((window["component"], window["dependency"]), ("foundation", "vendored-crates"))
        self.assertEqual(window["target_body_sha256"], hashlib.sha256(linked).hexdigest())
        self.assertEqual(window["source"]["body_sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual(row["direct_callers"], ["0x4e36ff6"])


if __name__ == "__main__":
    unittest.main()
