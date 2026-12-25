"""RE-010-i3912-usd-subaccount-text: saved bodies, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-010-i3912-usd-subaccount-text"


class UsdSubaccountText(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_window_and_one_bit_controls(self):
        self.assertIn("verified 2 windows 1052 bytes 984 raw-equal; 980 one-bit changes rejected",
                      self.run_script(PACKET / "packet.py", "--verify"))

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/action-wire-usd-subaccount-text.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        mine = [w for w in shard["windows"] if w["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertEqual(sorted((w["start"], w["end"], w["component"], w.get("dependency")) for w in mine),
                         sorted((w["start"], w["end"], w["component"], w["dependency"]) for w in doc["windows"]))


if __name__ == "__main__":
    unittest.main()
