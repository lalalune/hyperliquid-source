"""L1Map::remove for the ValidatorL1VoteAction map of #115 (0x4ddc220), issue 3906."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-vote-action-remove"
CENSUS = ROOT / "research/work-items/RE-008-alt-state-decoders/census.py"


class VoteActionRemove(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(CENSUS), "--packet", str(PACKET), "--verify"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 850 bytes 830 raw-equal", run.stdout)

    def test_registered_once(self):
        prefix = json.loads((PACKET / "plan.json").read_text())["prefix"]
        rows = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text())["windows"]
        mine = sorted((w["start"], w["end"]) for w in rows if w["id"].startswith(prefix))
        self.assertEqual(mine, [(0x4ddc220, 0x4ddc572)])


if __name__ == "__main__":
    unittest.main()
