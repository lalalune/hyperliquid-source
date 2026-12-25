"""RE-001-i3925-p01-bridge2-drop-v3: saved extent-mismatch body, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-p01-bridge2-drop-v3"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered


class Bridge2DropV3(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_window_is_a_recorded_extent_mismatch(self):
        out = self.run_script(PACKET / "packet.py", "--verify")
        self.assertIn("extent mismatch 0x3d09390 target 970 rebuild 967", out)
        self.assertIn("verified 1 windows 970 bytes 0 raw-equal", out)

    def test_registered_windows_are_the_packet_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/vaults-p01.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        # Wave 19 of #3906 replaced this row by a complete comparison and kept it as prior_candidate.
        rows = as_registered(shard["windows"], PACKET.name)
        mine = [w for w in rows if w["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in mine],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])
        self.assertTrue(all(w.get("comparison_mode") == "extent-mismatch" for w in mine))


if __name__ == "__main__":
    unittest.main()
