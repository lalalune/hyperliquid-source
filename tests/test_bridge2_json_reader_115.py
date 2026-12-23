"""Replay RE-011-i3917-bridge2-json-reader: the Bridge2 JSON state reader 0x1e75780 at codegen-units 12."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3917-bridge2-json-reader"
CENSUS = ROOT / "research/work-items/RE-010-alt-trading-state-json-decoders/census.py"
SHARD = ROOT / "research/byte-windows/fp-bridge-json-u12.json"


class Bridge2JsonReader115Tests(unittest.TestCase):
    def test_manifest_and_lockfile(self):
        self.assertNotIn("registry+", (PKT / "harness/Cargo.lock").read_text(encoding="utf-8"))
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)

    def test_census_verify_and_shard(self):
        out = subprocess.run([sys.executable, "-B", str(CENSUS), "--packet", str(PKT), "--verify"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("verified 1 windows 16844 bytes 15731 raw-equal", out)
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        rows = json.loads(SHARD.read_text(encoding="utf-8"))["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in rows],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(0x1E75780, 0x1E7994C)])
        self.assertEqual(rows[0]["component"], "bridge")
        self.assertNotIn("dependency", rows[0])


if __name__ == "__main__":
    unittest.main()
