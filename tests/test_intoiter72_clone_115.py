"""RE-005-node115-intoiter72-clone: vec::IntoIter<T72>::clone 0x27881a0, unmatched extent-mismatch candidate (issue 3929)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-intoiter72-clone"
SHARD = ROOT / "research/byte-windows/action-dispatch-intoiter72-clone.json"


class IntoIter72CloneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-intoiter72-clone/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'compare.py', 'offline.log', 'rebuilt.bin', 'records.json', 'src/main.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        r = subprocess.run([sys.executable, str(PACKET / "compare.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_stated_numbers(self):
        r = self.rec
        self.assertEqual((r["start"], r["end"], r["node_size"], r["ours_size"]), ("0x27881a0", "0x278837c", 476, 441))
        self.assertEqual((r["node_instructions"], r["ours_instructions"], r["mnemonic_lcs"], r["operand_exact_lcs"]),
                         (115, 109, 106, 75))
        self.assertFalse(r["matched"])
        self.assertIn("| 476 | 441 | 115 | 109 | 106 | 75 |", (PACKET / "README.md").read_text())
        log = (PACKET / "offline.log").read_text()
        self.assertIn("records reproduce", log)
        self.assertIn("rustc 1.95.0", log)

    def test_registered_once_as_unmatched(self):
        rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                for w in json.loads(p.read_text()).get("windows", [])
                if w.get("target") == "node115" and w["start"] < 0x278837c and w["end"] > 0x27881a0]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w["start"], w["end"]), (0x27881a0, 0x278837c))
        self.assertEqual(w["target_body_sha256"], self.rec["node_sha256"])
        if "comparison_mode" in w:
            self.assertEqual((w["component"], w["comparison_mode"]), ("action-dispatch", "extent-mismatch"))
            self.assertEqual((w["source"]["body_sha256"], w["source"]["length"]), (self.rec["ours_sha256"], 441))
            self.assertIn("unmatched", w["label"])
        else:
            # Upgraded to matched alloc <vec::IntoIter<T> as Clone>::clone in re-002-node115-order-into-iter-clone.json
            self.assertEqual((w["component"], w.get("dependency")), ("foundation", "rust-alloc"))
            self.assertEqual(w["source"]["length"], 476)
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/re-002-node115-order-into-iter-clone.json", reg["shards"])


if __name__ == "__main__":
    unittest.main()
