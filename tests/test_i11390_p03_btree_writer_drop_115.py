"""RE-001-i11390-p03-btree-writer-drop: saved bodies, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i11390-p03-btree-writer-drop"


class BtreeWriterDrop(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_windows_and_one_bit_controls(self):
        self.assertIn("verified 1 windows 247 bytes 219 raw-equal", self.run_script(PACKET / "packet.py", "--verify"))

    def test_registered_windows_are_the_packet_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/dep-rust-core-p03.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        prefix = PACKET.relative_to(ROOT).as_posix() + "/"
        mine = []
        for w in shard["windows"]:
            cur = w
            while cur and not cur.get("evidence", "").startswith(prefix):
                cur = cur.get("prior_candidate")
            if cur:
                self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                                 (cur["start"], cur["end"], cur["target_body_sha256"]))
                mine.append(cur)
        self.assertEqual(sorted((w["start"], w["end"], w["component"]) for w in mine),
                         sorted((w["start"], w["end"], w["component"]) for w in doc["windows"]))


if __name__ == "__main__":
    unittest.main()
