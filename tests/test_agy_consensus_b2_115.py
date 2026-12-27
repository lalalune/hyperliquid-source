"""RE-008: Node #115 consensus Batch 2 verification tests."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-agy-consensus-b2"
SHARD = "research/byte-windows/agy-consensus-b2.json"


class AgyConsensusBatch2Test(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'records.json', 'source/arc_drop/main.rs', 'source/config_clone/main.rs', 'verify.py'})
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_verify_stored_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("PASS check: 2 windows (1235 B)", run.stdout)

    def test_registered_and_pinned(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD, reg["shards"])
        for fname in ("bodies.bin", "records.json"):
            rel = f"research/work-items/{PACKET.name}/{fname}"
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((PACKET / fname).read_bytes()).hexdigest())
        shard_windows = json.loads((ROOT / SHARD).read_text())["windows"]
        self.assertEqual(len(shard_windows), 2)
        self.assertEqual([w["start"] for w in shard_windows], [0x59664C0, 0x5A8BEC0])
        for w in shard_windows:
            self.assertEqual(w["component"], "consensus")
            self.assertEqual(w["target"], "node115")
            self.assertNotIn("dependency", w)


if __name__ == "__main__":
    unittest.main()
