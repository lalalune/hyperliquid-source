"""RE-001-i3925-vaults-holding-value: saved body, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-holding-value"


class HoldingValue(unittest.TestCase):
    def test_saved_window_and_one_bit_controls(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "packet.py"), "--packet", str(PACKET), "--verify"],
                           cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 1 windows 649 bytes 639 raw-equal; 637 one-bit changes rejected", p.stdout)

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/vaults-lead.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        mine = [w for w in shard["windows"] if (w.get("prior_candidate") or w)["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in mine],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])
        self.assertEqual(mine[0]["start"], 0x3694920)


if __name__ == "__main__":
    unittest.main()
