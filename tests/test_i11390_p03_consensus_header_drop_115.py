"""RE-001-i11390-p03-consensus-header-drop: saved bodies, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i11390-p03-consensus-header-drop"


class ConsensusHeaderDrop(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_windows_and_one_bit_controls(self):
        self.assertIn("verified 1 windows 443 bytes 413 raw-equal", self.run_script(PACKET / "packet.py", "--verify"))

    def test_registered_windows_are_the_packet_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/dep-rust-core-p03.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        starts = {w["start"] for w in doc["windows"]}
        mine = packet_rows(ROOT, [w for w in shard["windows"] if w["start"] in starts], PACKET.name)
        self.assertEqual(sorted((w["start"], w["end"], w["component"]) for w in mine),
                         sorted((w["start"], w["end"], w["component"]) for w in doc["windows"]))


if __name__ == "__main__":
    unittest.main()
