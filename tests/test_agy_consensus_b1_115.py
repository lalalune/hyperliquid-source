"""RE-008 #3926: Node #115 consensus Batch 1 verification tests."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-agy-consensus-b1"
SHARD = "research/byte-windows/agy-consensus-b1.json"


class AgyConsensusBatch1Test(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines()
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_verify_stored_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("PASS check: 3 windows (1101 B)", run.stdout)

    def test_registered_and_pinned(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn(SHARD, reg["shards"])
        for fname in ("bodies.bin", "records.json"):
            rel = f"research/work-items/{PACKET.name}/{fname}"
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((PACKET / fname).read_bytes()).hexdigest())
        shard_windows = json.loads((ROOT / SHARD).read_text(encoding='utf-8'))["windows"]
        self.assertEqual(len(shard_windows), 3)
        self.assertEqual([w["start"] for w in shard_windows], [0x4FAE100, 0x57E8870, 0x4FBB4C0])
        for w in shard_windows:
            self.assertEqual(w["component"], "consensus")
            self.assertEqual(w["target"], "node115")
            self.assertNotIn("dependency", w)


if __name__ == "__main__":
    unittest.main()
