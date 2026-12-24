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

    def test_window_is_the_later_exact_match(self):
        """The unmatched candidate of this packet was retired for the exact match of foundation wave 7."""
        shards = os.path.join(ROOT, "research/byte-windows")
        old = json.load(open(os.path.join(shards, "storage-p01-rebuilds.json")))["windows"]
        self.assertEqual([w["id"] for w in old if w["start"] == 0x1502F90], [])
        new = json.load(open(os.path.join(shards, "fp-foundation-3906-dec24-wave7.json")))["windows"]
        w = [w for w in new if w["start"] == 0x1502F90]
        self.assertEqual([(w["end"], w["component"]) for w in w], [(0x1503323, "foundation")])


if __name__ == "__main__":
    unittest.main()
