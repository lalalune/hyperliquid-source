"""RE-001-i11390-p03-l70-slice-drop: saved bodies, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i11390-p03-l70-slice-drop"


class L70SliceDrop(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_windows_and_one_bit_controls(self):
        self.assertIn("verified 2 windows 538 bytes 475 raw-equal", self.run_script(PACKET / "packet.py", "--verify"))

    def test_registered_windows_are_the_packet_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/dep-rust-core-p03.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        prefix = PACKET.relative_to(ROOT).as_posix() + "/"
        def has_ev(w):
            cur = w
            while isinstance(cur, dict):
                if cur.get("evidence", "").startswith(prefix):
                    return True
                cur = cur.get("prior_candidate")
            return False
        mine = [w for w in shard["windows"] if has_ev(w)]
        self.assertEqual(sorted((w["start"], w["end"], w["component"]) for w in mine),
                         sorted((w["start"], w["end"], w["component"]) for w in doc["windows"]))


if __name__ == "__main__":
    unittest.main()
