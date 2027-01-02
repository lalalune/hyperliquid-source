"""RE-002-i11389-p18-pending-agent-removals: replay of the AgentTrackerCompact user_to_pending_agent_removals pretty JSON writer against node 115 (no build, no execution)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p18-pending-agent-removals"
SHARD = ROOT / "research/byte-windows/vendored-p18-pending-agent-removals.json"


class PendingAgentRemovalsTests(unittest.TestCase):
    def test_replay_and_controls(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("0x46591c0 3451 bytes 3252 raw equal 50 fields 0 lsda", r.stdout)
        self.assertIn("verified 1 functions 3451 bytes", r.stdout)
        self.assertIn("controls rejected: 7", r.stdout)

    def test_shard_matches_records(self):
        rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        (w,) = json.loads(SHARD.read_text(encoding='utf-8'))["windows"]
        (m,) = rec["models"]
        self.assertEqual((w["start"], w["end"]), (int(m["address"], 16), int(m["end"], 16)))
        orig = w
        while isinstance(orig, dict) and orig["source"]["body_sha256"] != m["body_sha256"] and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["source"]["body_sha256"], m["body_sha256"])
        self.assertEqual(w["target_body_sha256"], m["target_body_sha256"])
        self.assertEqual(w["dependency"], "vendored-crates")
        self.assertIn("user_to_pending_agent_removals", w["label"])

    def test_iterator_and_writers_are_bound(self):
        rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        targets = {r["target"] for r in rec["referents"]}
        self.assertTrue({"0x37ca490", "0x3ee7590", "0x4592eb0", "0x4713ba0"} <= targets)


if __name__ == "__main__":
    unittest.main()
