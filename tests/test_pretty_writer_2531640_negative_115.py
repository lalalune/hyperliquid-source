import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-pretty-writer-2531640-negative"


class PrettyWriter2531640Negative(unittest.TestCase):
    def test_static_replay_and_corruption_controls(self):
        run = subprocess.run(
            [sys.executable, str(PACKET / "replay.py")],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('"literal_corruption_rejected": true', run.stdout)
        self.assertIn('"relocation_corruption_remains_masked": true', run.stdout)
        self.assertIn('"direct_call_xrefs": ["0x2d57d31"]', run.stdout)

    def test_all_eight_profiles_are_negative(self):
        doc = json.loads((PACKET / "rebuild-summary.json").read_bytes())
        self.assertEqual([p["units"] for p in doc["profiles"]], [1, 2, 4, 5, 8, 12, 16, 32])
        for profile in doc["profiles"]:
            self.assertEqual(profile["candidate_hits"], [])
            self.assertNotIn(1870, profile["nearest_extents"])
        positive = next(p for p in doc["profiles"] if p["units"] == 8)["positive_control"]
        self.assertEqual(positive["raw_equal"], 741)
        self.assertEqual(positive["relocation_fields"], 15)
        self.assertTrue(positive["literal_corruption_rejected"])
        self.assertTrue(positive["relocation_corruption_remains_masked"])

    def test_raw_target_evidence(self):
        target = (PACKET / "target-disassembly.txt").read_text()
        caller = (PACKET / "caller-disassembly.txt").read_text()
        relocations = (PACKET / "target-relocations.txt").read_text()
        self.assertIn("2531640:", target)
        self.assertIn("2531d88:", target)
        self.assertNotIn("2531d8e:", target)
        self.assertIn("2d57d31:", caller)
        self.assertIn("callq\t0x2531640", caller)
        self.assertIn("00000000064df508 R_X86_64_GLOB_DAT        memcpy", relocations)


if __name__ == "__main__":
    unittest.main()
