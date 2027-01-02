"""RE-001-i11390-p03-key-tree-guard: saved bodies, reference checks and registration against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i11390-p03-key-tree-guard"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402


class KeyTreeGuard(unittest.TestCase):
    def run_script(self, *args):
        p = subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_saved_windows_and_one_bit_controls(self):
        self.assertIn("verified 1 windows 1014 bytes 977 raw-equal; 974 one-bit changes rejected", self.run_script(PACKET / "packet.py", "--verify"))

    def test_registered_windows_are_the_packet_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/dep-rust-core-p03.json").read_text(encoding='utf-8'))
        doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        mine = [w for w in as_registered(shard["windows"], PACKET.name) if w["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertEqual(sorted((w["start"], w["end"], w["component"]) for w in mine),
                         sorted((w["start"], w["end"], w["component"]) for w in doc["windows"]))


if __name__ == "__main__":
    unittest.main()
