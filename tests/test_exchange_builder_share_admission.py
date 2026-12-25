"""#115 exchange checks. Raw ET_REL replay does not require Rust or an x86 host."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-builder-share-admission"


class BuilderAdmission115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "comparison.json").read_text())

    def test_replay(self):
        subprocess.run([sys.executable, "-B", PACKET / "validate.py"], cwd=ROOT,
                       check=True, capture_output=True)

    def test_unplaced_source(self):
        src = (PACKET / "shares.bin").read_bytes()
        row, = self.doc["records"]
        self.assertEqual((row["start"], row["end"], row["source_offset"], len(src)),
                         (0x2D44B30, 0x2D44EEA, 0, 954))
        self.assertEqual(sha256(src).hexdigest(), row["source_body_sha256"])
        self.assertNotEqual(row["source_body_sha256"], row["target_body_sha256"])
        self.assertEqual([m["offset"] for m in row["relocations"]],
                         [138, 198, 365, 530, 559, 711, 887, 936, 944, 950])
        for m in row["relocations"]:
            i = m["offset"]
            self.assertEqual(src[i:i + 4], bytes(4))
        self.assertEqual(self.doc["comparison"]["equal_non_relocation_bytes"], 914)
        self.assertEqual(self.doc["controls"], dict(flips_rejected=954, shifts_rejected=10,
                                                    bad_extents_rejected=2))

    def test_callers_and_retained_nonmatches(self):
        self.assertEqual([r["instruction"] for r in self.doc["callers"]], [0x2D413F5, 0x2D41F54])
        matrix = [[r["non_relocation_differences"] for r in p["callees"]]
                  for p in self.doc["profiles"]]
        self.assertEqual(matrix, [[0, 0, None, 766, 0], [0, None, 0, 766, 0]])

    def test_fixture_manifest(self):
        f = json.loads((PACKET / "fixtures.json").read_text())
        self.assertEqual(f["node_sha256"], self.doc["sha256"])
        self.assertEqual(f["cases"], f["distinct_inputs"])
        self.assertEqual(f["cases_by_status"],
                         {"317": 51, "318": 157, "319": 157, "320": 118, "418": 196})
        self.assertEqual(f["x86_status_sha256"], f["rust_status_sha256"])


if __name__ == "__main__":
    unittest.main()
