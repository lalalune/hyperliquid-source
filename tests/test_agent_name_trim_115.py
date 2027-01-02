"""RE-010-i3912-agent-name-trim: saved body, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-010-i3912-agent-name-trim"


class AgentNameTrim(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_window_and_one_bit_controls(self):
        self.assertIn("verified 1 windows 130 bytes 111 raw-equal; 110 one-bit changes rejected",
                      self.run_script(PACKET / "packet.py", "--verify"))

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/action-dispatch-agent-name-trim.json").read_text(encoding='utf-8'))
        doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        prefix = PACKET.relative_to(ROOT).as_posix() + "/"
        def matches_packet(w):
            cur = w
            while cur is not None:
                if str(cur.get("evidence", "")).startswith(prefix):
                    return True
                cur = cur.get("prior_candidate")
            return False
        mine = [w for w in shard["windows"] if matches_packet(w)]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in mine],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])


if __name__ == "__main__":
    unittest.main()
