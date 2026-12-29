"""RE-005-node115-clearinghouse-fold (preserved prior_candidate) and upgraded exact match 0x2703230 (RE-007 #3920)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-clearinghouse-fold"
UPGRADED = ROOT / "research/work-items/RE-007-i3920-clearinghouse-fold-2703230"
SHARD = ROOT / "research/byte-windows/dex-registry-clearinghouse-fold.json"


class ClearinghouseFoldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        r = subprocess.run([sys.executable, str(PACKET / "compare.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_stated_numbers(self):
        r = self.rec
        self.assertEqual((r["start"], r["end"], r["node_size"], r["ours_size"]), ("0x2703230", "0x27039e1", 1969, 1974))
        self.assertEqual((r["node_instructions"], r["ours_instructions"], r["mnemonic_lcs"], r["operand_exact_lcs"]),
                         (381, 380, 302, 85))
        self.assertFalse(r["matched"])
        self.assertIn("| 1969 | 1974 | 381 | 380 | 302 | 85 |", (PACKET / "README.md").read_text())
        log = (PACKET / "offline.log").read_text()
        self.assertIn("records reproduce", log)
        self.assertIn("rustc 1.95.0", log)

    def test_registered_once_preserving_prior_candidate(self):
        rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                for w in json.loads(p.read_text()).get("windows", [])
                if w.get("target") == "node115" and w["start"] < 0x27039e1 and w["end"] > 0x2703230]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w["start"], w["end"], w["component"]), (0x2703230, 0x27039e1, "dex-registry"))
        self.assertNotIn("comparison_mode", w)
        self.assertEqual(w["target_body_sha256"], self.rec["node_sha256"])
        self.assertEqual(w["source"]["length"], 1969)
        self.assertEqual(w["evidence"], "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json")
        # Superseded unmatched candidate preserved verbatim in prior_candidate
        prior = w["prior_candidate"]
        self.assertEqual((prior["start"], prior["end"], prior["component"], prior["comparison_mode"]),
                         (0x2703230, 0x27039e1, "dex-registry", "extent-mismatch"))
        self.assertEqual(prior["target_body_sha256"], self.rec["node_sha256"])
        self.assertEqual((prior["source"]["body_sha256"], prior["source"]["length"]), (self.rec["ours_sha256"], 1974))
        self.assertIn("unmatched", prior["label"])
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), reg["shards"])
        self.assertTrue((UPGRADED / "records.json").is_file())


if __name__ == "__main__":
    unittest.main()
