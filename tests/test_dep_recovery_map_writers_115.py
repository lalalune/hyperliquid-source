"""Offline checks of the dep-recovery map writers and key collections of node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-dep-recovery-map-writers"
SHARD = ROOT / "research/byte-windows/dep-recovery-w2.json"


class MapWriters(unittest.TestCase):
    def test_replay_and_controls(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("verified 12 functions 18040 bytes", r.stdout)
        self.assertIn("controls rejected:", r.stdout)

    def test_locks_have_no_external_source(self):
        for lock in ("harness/Cargo.lock", "rows/Cargo.lock"):
            self.assertNotIn("source = ", (PACKET / lock).read_text())

    def test_shard_matches_records(self):
        models = json.loads((PACKET / "records.json").read_text())["models"]
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual({(w["start"], w["end"], w["target_body_sha256"]) for w in windows},
                         {(int(m["address"], 16), int(m["end"], 16), m["target_body_sha256"]) for m in models})
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("records.json", "bodies.bin"):
            path = PACKET / name
            self.assertEqual(pins[path.relative_to(ROOT).as_posix()], hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
