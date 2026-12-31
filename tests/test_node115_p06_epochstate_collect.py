"""Verify the RE-001-node115-p06-epochstate-collect packet against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-p06-epochstate-collect"
SHARD = ROOT / "research/byte-windows/p06-epochstate-collect.json"


EXPECTED_MANIFEST_ENTRIES = (
    'README.md',
    'bodies.bin',
    'census.json',
    'census.py',
    'harness/Cargo.lock',
    'harness/Cargo.toml',
    'harness/src/l1_map.rs',
    'harness/src/main.rs',
    'offline.log',
    'plan.json',
)


class TestP06EpochStateCollect(unittest.TestCase):
    def test_census_verify_and_corruption_controls(self):
        proc = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified 1 windows 690 bytes 623 raw-equal", proc.stdout)

    def test_manifest_lockfile_and_shard(self):
        self.assertEqual(
            sorted(line.split(None, 1)[1].strip().lstrip("*")
                   for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
                   if line.strip()),
            sorted(EXPECTED_MANIFEST_ENTRIES),
            "manifest entries mismatch",
        )
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("registry+", (PKT / "harness/Cargo.lock").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in shard["windows"]], [w["start"] for w in doc["windows"]])
        self.assertTrue(all(w["component"] == "foundation" and w.get("dependency") == "rust-alloc" for w in shard["windows"]))

    def test_only_the_epoch_collect_is_credited(self):
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in doc["windows"]], [0x3ddb0e0])
        for w in doc["windows"]:
            self.assertRegex(w["symbol"], r"^<alloc::vec::Vec<\(u64, p06epoch::EpochState\)> as .*::from_iter$")


if __name__ == "__main__":
    unittest.main()
