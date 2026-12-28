"""Verify the RE-001-node115-p06-f64-outline packet against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-p06-f64-outline"
SHARD = ROOT / "research/byte-windows/p06-f64-outline.json"


class TestP06F64Outline(unittest.TestCase):
    def test_census_verify(self):
        proc = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified 2 windows 1382 bytes 1278 raw-equal", proc.stdout)

    def test_manifest_lockfile_and_shard(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-p06-f64-outline/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/base_l1map/Cargo.toml', 'harness/base_l1map/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("registry+", (PKT / "harness/Cargo.lock").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in shard["windows"]], [w["start"] for w in doc["windows"]])
        self.assertEqual({w["start"]: w["component"] for w in shard["windows"]}, {0x3673480: "abci", 0x3BF0E80: "exchange"})
        self.assertTrue(all("dependency" not in w for w in shard["windows"]))

    def test_only_outline_f64_writers_are_credited(self):
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in doc["windows"]], [0x3673480, 0x3BF0E80])
        for w in doc["windows"]:
            self.assertRegex(w["symbol"], r"^<p06f64::(EmaTracker|VmbFloat) as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<")


if __name__ == "__main__":
    unittest.main()
