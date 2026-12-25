"""RE-001-i3925-p01-deposit-core: saved extent-mismatch body, instruction count and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-p01-deposit-core"


class DepositCore(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_window_is_a_recorded_extent_mismatch(self):
        out = self.run_script(PACKET / "packet.py", "--verify")
        self.assertIn("extent mismatch 0x44ae810 target 2769 rebuild 2754", out)
        self.assertIn("verified 1 windows 2769 bytes 0 raw-equal", out)

    def test_instruction_count(self):
        out = self.run_script(PACKET / "eqcount.py", "--saved")
        self.assertIn("target 2769 B 606 instructions; rebuild 2754 B 599 instructions; equal in sequence 504", out)

    def test_window_is_withdrawn_for_the_compiled_match(self):
        shard = json.loads((ROOT / "research/byte-windows/vaults-p01.json").read_text())
        mine = [w for w in shard["windows"] if w["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertEqual(mine, [])
        withdrawn = json.loads((PACKET / "withdrawn.json").read_text())["withdrawn"]
        self.assertEqual([(w["start"], w["end"]) for w in withdrawn], [("0x44ae810", "0x44af2e1")])
        lead = json.loads((ROOT / "research/byte-windows/vaults-lead.json").read_text())
        match = [w for w in lead["windows"] if w["start"] == 0x44AE810]
        self.assertEqual([(w["end"], (w.get("prior_candidate") or w)["evidence"]) for w in match],
                         [(0x44AF2E1, "research/work-items/RE-001-i3925-vaults-deposit-core-match/census.json")])

    def test_log_records_the_withdraw_control(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("verified 1 windows 2831 bytes 2552 raw-equal; 2551 one-bit changes rejected", log)


if __name__ == "__main__":
    unittest.main()
