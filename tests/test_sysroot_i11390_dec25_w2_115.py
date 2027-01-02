import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11390-sysroot-dec25-w2"
SHARD = ROOT / "research/byte-windows/dep-sysroot-11390-dec25-w2.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
EXTENTS = [(0x5B793C0, 0x5B796A4, "rust-alloc"), (0x5ACF4D0, 0x5ACF65E, "rust-core"), (0x4FC1660, 0x4FC1C58, None), (0x46DD140, 0x46DD263, "rust-core")]


class SysrootWave2Tests(unittest.TestCase):
    def test_manifest_and_windows(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w.get("dependency")) for w in windows], EXTENTS)

    def test_no_registry_crates(self):
        for lock in sorted(PACKET.rglob("Cargo.lock")):
            self.assertNotIn("registry+", lock.read_text(), lock)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_bodies_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 4 functions 2957 bytes", run.stdout)
        self.assertIn("controls rejected: 26 not applicable: 10", run.stdout)


if __name__ == "__main__":
    unittest.main()
