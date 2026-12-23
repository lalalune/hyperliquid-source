#!/usr/bin/env python3
"""RE-009-node115-btree-intoiter-drop: rebuilt btree IntoIter Drop::drop against node 115 (no build needed)."""
import hashlib, json, os, subprocess, sys, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
P = os.path.join(ROOT, "research/work-items/RE-009-node115-btree-intoiter-drop")


class BtreeIntoIterDrop(unittest.TestCase):
    def test_verify(self):
        r = subprocess.run([sys.executable, os.path.join(P, "match.py"), "--verify"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("match.json reproduces: True", r.stdout)
        self.assertIn("bytes differing outside relocations: 2", r.stdout)

    def test_record(self):
        rec = json.load(open(os.path.join(P, "match.json")))["records"][0]
        self.assertEqual((rec["start"], rec["end"], rec["bytes"]), (0x24842D0, 0x248444B, 379))
        self.assertFalse(rec["unmasked_equal"])
        self.assertEqual(rec["unmasked_diff_offsets"], [0xE4, 0x121])
        self.assertEqual(rec["relocations_bound"], 3)
        blob = open(os.path.join(P, "rebuilt.bin"), "rb").read()
        self.assertEqual(hashlib.sha256(blob).hexdigest(), rec["source_body_sha256"])

    def test_window_label(self):
        d = json.load(open(os.path.join(ROOT, "research/byte-windows/storage-p01-rebuilds.json")))
        w = [w for w in d["windows"] if w["start"] == 0x24842D0]
        self.assertEqual(len(w), 1)
        self.assertIn("unmatched same-extent candidate", w[0]["label"])
        self.assertEqual((w[0]["component"], w[0]["dependency"]), ("foundation", "rust-alloc"))


if __name__ == "__main__":
    unittest.main()
