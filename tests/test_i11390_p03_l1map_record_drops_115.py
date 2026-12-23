"""RE-001-i11390-p03-l1map-record-drops: saved bodies, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i11390-p03-l1map-record-drops"


class L1MapRecordDrops(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_windows_and_one_bit_controls(self):
        self.assertIn("verified 6 windows 1980 bytes 1830 raw-equal", self.run_script(PACKET / "packet.py", "--verify"))

    def test_extents_are_registered_once_elsewhere(self):
        "Main dropped these windows as duplicates (merge 855a03e3e8); other compiled packets register the same extents."
        doc = json.loads((PACKET / "census.json").read_text())
        rows = []
        for p in sorted((ROOT / "research/byte-windows").glob("*.json")):
            rows += [w for w in json.loads(p.read_text()).get("windows", []) if w.get("target") == "node115"]
        mine = PACKET.relative_to(ROOT).as_posix() + "/"
        self.assertFalse([w for w in rows if w["evidence"].startswith(mine)])
        for w in doc["windows"]:
            same = [r for r in rows if (r["start"], r["end"]) == (w["start"], w["end"])]
            self.assertEqual(len(same), 1, hex(w["start"]))


if __name__ == "__main__":
    unittest.main()
