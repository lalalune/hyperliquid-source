"""Recheck the RE-008-fam-a-order-decoders packet against node #115 and its own registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-fam-a-order-decoders"


class TestFamAOrderDecoders115(unittest.TestCase):
    def test_manifest_and_local_paths(self):
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)
        for h in ("state", "wires"):
            self.assertNotIn("registry+", (PKT / h / "Cargo.lock").read_text())

    def test_bodies_match_the_target(self):
        out = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], capture_output=True, text=True, check=True).stdout
        doc = json.loads((PKT / "census.json").read_text())
        self.assertIn(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes", out)

    def test_shard_holds_exactly_the_census(self):
        doc = json.loads((PKT / "census.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows/fam-a-order-decoders.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in rows],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])


if __name__ == "__main__":
    unittest.main()
