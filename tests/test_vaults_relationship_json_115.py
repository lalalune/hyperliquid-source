"""RE-001-i3925-vaults-relationship-json: saved bodies, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-relationship-json"


class RelationshipJson(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_windows_and_one_bit_controls(self):
        self.assertIn("verified 6 windows 9108 bytes", self.run_script(PACKET / "packet.py", "--verify"))

    def test_serde_json_line_numbers(self):
        out = self.run_script(PACKET / "serde_json_lines.py")
        self.assertIn("1.0.152 fits 59 misses 0", out)
        self.assertIn("1.0.154 fits 47 misses 12", out)

    def test_registered_windows_are_the_packet_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/vaults-p01.json").read_text())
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
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in mine],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])


if __name__ == "__main__":
    unittest.main()
