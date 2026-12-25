"""RE-001-i3925-p01-withdraw-gate: saved matched body of the vault withdrawal gate, instruction metric and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-p01-withdraw-gate"


class WithdrawGate(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_window_matches_outside_relocations(self):
        out = self.run_script(PACKET / "packet.py", "--verify")
        self.assertNotIn("extent mismatch", out)
        self.assertIn("verified 1 windows 2831 bytes 2552 raw-equal; 2551 one-bit changes rejected", out)

    def test_saved_body_instruction_agreement(self):
        out = self.run_script(PACKET / "eqcount.py", "--saved")
        self.assertIn("target 2831 B 622 instructions; rebuild 2831 B 622 instructions; equal in sequence 622", out)

    def test_registered_windows_are_the_packet_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/vaults-p01.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        mine = [w for w in shard["windows"] if (w.get("prior_candidate") or w)["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in mine],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])
        self.assertEqual(len(mine), 1)
        self.assertTrue(all(w.get("comparison_mode") != "extent-mismatch" for w in mine))
        self.assertTrue(all("EXTENT MISMATCH" not in w["label"] for w in mine))


if __name__ == "__main__":
    unittest.main()
