"""RE-001-i3925-p01-perp-px-check: saved near-miss body, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-p01-perp-px-check"
sys.path.insert(0, str(ROOT / "tools"))


class PerpPxCheck(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_window_is_a_recorded_near_miss(self):
        out = self.run_script(PACKET / "packet.py", "--verify")
        self.assertIn("near misses 1 windows, 2 non-relocation bytes differ", out)
        self.assertIn("verified 1 windows 571 bytes 508 raw-equal", out)

    def test_registered_windows_are_the_packet_windows(self):
        from byte_progress import load_registry
        doc = json.loads((PACKET / "census.json").read_text())
        prefix = PACKET.relative_to(ROOT).as_posix() + "/"
        mine = []
        for w in load_registry(ROOT)["windows"]:
            if w["evidence"].startswith(prefix):
                mine.append(w)
            else:
                cur = w
                while cur and not cur.get("prior_candidate", {}).get("evidence", "").startswith(prefix):
                    cur = cur.get("prior_candidate")
                if cur is not None:
                    # A later packet matched this body and kept the comparison made here.
                    self.assertIn("RE-004-node115-perp-px-check-wire-id/", cur["evidence"])
                    self.assertNotIn("comparison_mode", cur)
                    mine.append(w)
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in mine],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])
        self.assertTrue(all(w["near"] for w in doc["windows"]))


if __name__ == "__main__":
    unittest.main()
