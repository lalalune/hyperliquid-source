"""RE-005-node115-clearinghouse-fold: vec::IntoIter<Order>::fold 0x2703230, unmatched extent-mismatch candidate (issue 3929)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-clearinghouse-fold"
SHARD = ROOT / "research/byte-windows/dex-registry-clearinghouse-fold.json"


class ClearinghouseFoldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def test_manifest(self):
        self.assertEqual({line.split("  ", 1)[1] for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'Cargo.toml', 'Cargo.lock', 'README.md', 'build.sh', 'compare.py', 'offline.log', 'rebuilt.bin', 'records.json', 'src/main.rs', 'ev/Cargo.toml', 'ev/src/lib.rs'})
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

    def test_registered_once_as_unmatched(self):
        rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                for w in json.loads(p.read_text()).get("windows", [])
                if w.get("target") == "node115" and w["start"] < 0x27039e1 and w["end"] > 0x2703230]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w["start"], w["end"], w["component"], w["comparison_mode"]),
                         (0x2703230, 0x27039e1, "dex-registry", "extent-mismatch"))
        self.assertEqual(w["target_body_sha256"], self.rec["node_sha256"])
        self.assertEqual((w["source"]["body_sha256"], w["source"]["length"]), (self.rec["ours_sha256"], 1974))
        self.assertIn("unmatched", w["label"])
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), reg["shards"])


if __name__ == "__main__":
    unittest.main()
