#!/usr/bin/env python3
"""RE-009-node115-tmp-path: rebuilt base::fu::tmp_path against node 115 (no build needed)."""
import hashlib, json, os, subprocess, sys, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
P = os.path.join(ROOT, "research/work-items/RE-009-node115-tmp-path")


class TmpPath(unittest.TestCase):
    def test_verify(self):
        r = subprocess.run([sys.executable, os.path.join(P, "match.py"), "--verify"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("match.json reproduces: True", r.stdout)
        self.assertIn("bytes differing outside relocations: 10", r.stdout)

    def test_records(self):
        doc = json.load(open(os.path.join(P, "match.json")))
        tp, ctl = doc["records"]
        self.assertEqual((tp["start"], tp["end"], tp["bytes"]), (0x1502F90, 0x1503323, 915))
        self.assertFalse(tp["unmasked_equal"])
        self.assertEqual(len(tp["unmasked_diff_offsets"]), 10)
        self.assertTrue(ctl["unmasked_equal"])
        blob = open(os.path.join(P, "rebuilt.bin"), "rb").read()
        self.assertEqual(hashlib.sha256(blob[:915]).hexdigest(), tp["source_body_sha256"])

    def test_window_label(self):
        d = json.load(open(os.path.join(ROOT, "research/byte-windows/storage-p01-rebuilds.json")))
        w = [w for w in d["windows"] if w["start"] == 0x1502F90]
        self.assertEqual(len(w), 1)
        self.assertIn("unmatched same-extent candidate", w[0]["label"])
        self.assertEqual(w[0]["component"], "foundation")


if __name__ == "__main__":
    unittest.main()
