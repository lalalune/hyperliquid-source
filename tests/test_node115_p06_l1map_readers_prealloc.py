"""Verify the RE-001-i3912-p06-l1map-readers-prealloc packet against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i3912-p06-l1map-readers-prealloc"
SHARD = ROOT / "research/byte-windows/p06pre-l1map-readers.json"


class TestP06L1MapReadersPrealloc(unittest.TestCase):
    def test_census_verify_and_corruption_controls(self):
        proc = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified", proc.stdout)

    def test_manifest_lockfile_and_shard(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3912-p06-l1map-readers-prealloc/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/combos.rs', 'harness/l/src/combos2.rs', 'harness/l/src/ids.rs', 'harness/l/src/l1.rs', 'harness/l/src/lib.rs', 'harness/l/src/prealloc.rs', 'offline.log', 'plan.json'])
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("registry+", (PKT / "harness/Cargo.lock").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in shard["windows"]], [w["start"] for w in doc["windows"]])

    def test_first_party_credit_is_only_for_the_map_reader(self):
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        for w in doc["windows"]:
            reader = w["symbol"].startswith("<p06rows::l1::Rows<")  # symbols are stored cut to 400 characters
            self.assertEqual(w["dependency"] is None, reader, w["symbol"])


if __name__ == "__main__":
    unittest.main()
