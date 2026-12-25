"""RE-010: archived comparison of the second spot state PrettyFormatter serializer 0x5af02c0."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-spot-state-pretty-5af02c0"
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, load_registry


class SpotStatePretty(unittest.TestCase):
    def test_window(self):
        image = load_image(expected="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        records = json.loads((PACKET / "bindings.json").read_text())["records"]
        evidence = str((PACKET / "bindings.json").relative_to(ROOT))
        def _unwrap_ev(w):
            cur = w
            while isinstance(cur, dict):
                if cur.get("evidence") == evidence:
                    return cur
                cur = cur.get("prior_candidate")
            return None
        windows = [u for w in load_registry(ROOT)["windows"] if (u := _unwrap_ev(w)) is not None]
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(0x5AF02C0, 0x5AF02C0 + 889)])
        self.assertEqual(len(records), 1)
        row, window = records[0], windows[0]
        start, end = row["start"], row["end"]
        self.assertEqual(image.exact_fde(start), (start, end))
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        source = code[row["source_offset"]:][:end - start]
        self.assertEqual(len(code), 889)
        self.assertTrue(compare(source, linked, row["relocations"])["relocation_qualified"])
        masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        self.assertEqual(masked, {i for b in row["bindings"] for i in range(b["offset"], b["offset"] + 4)})
        self.assertEqual(len(row["relocations"]), 33)
        self.assertEqual(window["component"], "exchange")
        self.assertEqual(window["target_body_sha256"], hashlib.sha256(linked).hexdigest())
        self.assertEqual(window["source"]["body_sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual(row["direct_callers"], ["0x55e95a5", "0x55e9a35"])


if __name__ == "__main__":
    unittest.main()
