"""MessagePack L1Map visitors over the vote-action and tracker types with the prealloc helper, node #115 (issue 3906)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-l1map-rmp-visitors-vote-actions"


class L1MapRmpVisitorsVoteActions(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "visitors.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("6 windows 6376 bytes 5942 raw-equal 6 bodies 0 with all callee sizes equal", run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        self.assertEqual({w["component"] for w in rows}, {"foundation"})


if __name__ == "__main__":
    unittest.main()
