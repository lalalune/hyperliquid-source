"""RE-010-i3912-ordertype-rmp: saved body, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
PACKET = ROOT / "research/work-items/RE-010-i3912-ordertype-rmp"


class OrderTypeRmp(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_window_and_one_bit_controls(self):
        self.assertIn("verified 1 windows 407 bytes 359 raw-equal; 359 one-bit changes rejected",
                      self.run_script(PACKET / "packet.py", "--packet", PACKET, "--verify"))

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/action-wire-ordertype-rmp.json").read_text(encoding='utf-8'))
        doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        mine = [w for w in map(unfilled, shard["windows"]) if w["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in mine],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])


if __name__ == "__main__":
    unittest.main()
