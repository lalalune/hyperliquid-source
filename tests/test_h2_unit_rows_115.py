"""Replay the rows of RE-002-i11389-h2-unit-rows against node #115 and check their windows."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry

HERE = ROOT / "research/work-items/RE-002-i11389-h2-unit-rows"
SIZES = {0x151D0F0: 21549, 0x2A7C890: 16529, 0x2F1E760: 584}


class H2UnitRows(unittest.TestCase):
    def test_replay_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(HERE / "verify.py"), "--controls"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 3 functions 38662 bytes", run.stdout)
        self.assertIn("controls rejected: ", run.stdout)

    def test_registered_extents(self):
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] in SIZES}
        self.assertEqual({k: w["end"] - w["start"] for k, w in rows.items()}, SIZES)
        self.assertTrue(all(w["evidence"].startswith(str(HERE.relative_to(ROOT))) for w in rows.values()))


if __name__ == "__main__":
    unittest.main()
