"""MIT. Static check of RE-006-node115-level-check-518f240 (committed probe body vs node #115 0x518f240)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-level-check-518f240"


class LevelCheck518f240(unittest.TestCase):
    def test_check_passes(self):
        r = subprocess.run([sys.executable, str(PKT / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_recorded_distance_is_a_near_miss(self):
        rec = json.loads((PKT / "records.json").read_text())
        self.assertEqual(rec["target"], "0x518f240")
        self.assertEqual(rec["target_size"], 1515)
        self.assertEqual(rec["size"], 1499)
        self.assertEqual(rec["structural_diff_lines"], 9)
        self.assertEqual(rec["exact_normalized_diff_lines"], 11)

    def test_flipped_body_byte_is_detected(self):
        body = bytearray((PKT / "bodies.bin").read_bytes())
        rec = json.loads((PKT / "records.json").read_text())
        import hashlib
        body[0x20] ^= 1
        self.assertNotEqual(hashlib.sha256(body).hexdigest(), rec["body_sha256"])

    def test_cold_block_order_differs(self):
        r = subprocess.run([sys.executable, str(PKT / "check.py"), "--panics"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        lines = r.stdout.splitlines()
        self.assertTrue(lines[0].startswith("target") and lines[0].endswith("[3]), ('0x5cd', ['0x29a'], [2]), ('0x5dc', ['0x156'], [1])]"))
        self.assertTrue(lines[1].startswith("probe") and lines[1].endswith("[2]), ('0x5a7', ['0x578'], [3]), ('0x5cc', ['0x146'], [1])]"))

    def test_no_window_claimed(self):
        bw = json.loads((ROOT / "research/byte-windows.json").read_text())
        ws = list(bw["windows"])
        for rel in bw.get("shards", []):
            ws += json.loads((ROOT / rel).read_text())["windows"]
        hits = [w for w in ws if w.get("target") == "node115" and w["start"] < 0x518f82b and 0x518f240 < w["end"]]
        # RE-006-i3915-levelcheck registered this function later, with its own body. This near miss still claims nothing.
        near_miss = json.loads((PKT / "records.json").read_text())["body_sha256"]
        self.assertLessEqual(len(hits), 1)
        for w in hits:
            self.assertEqual((w["start"], w["end"]), (0x518f240, 0x518f82b))
            self.assertNotIn(PKT.name, json.dumps(w))
            self.assertNotEqual(w["source"]["body_sha256"], near_miss)


if __name__ == "__main__":
    unittest.main()
