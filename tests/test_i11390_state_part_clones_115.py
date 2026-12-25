"""RE-010-i11390-state-part-clones: saved bodies, reference checks and registration against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-010-i11390-state-part-clones"
SCRIPT = ROOT / "research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py"


class StatePartClones(unittest.TestCase):
    def test_saved_windows_and_one_bit_controls(self):
        p = subprocess.run([sys.executable, "-B", str(SCRIPT), "--packet", str(PACKET), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 4 windows 5049 bytes 4820 raw-equal; 4805 one-bit changes rejected", p.stdout)

    def test_every_map_operation_is_an_equal_function(self):
        doc = json.loads((PACKET / "census.json").read_text())
        maps = [r for w in doc["windows"] for r in w["references"] if "clone_subtree" in r["symbol"] or "VecDeque" in r["symbol"]]
        self.assertEqual(len(maps), 12)
        self.assertEqual({r["verdict"] for r in maps}, {"function equal"})

    def test_registered_windows_are_the_packet_windows(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        shard = json.loads((ROOT / plan["shard"]).read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        key = lambda w: (w["start"], w["end"], w["component"], w.get("dependency"))
        self.assertEqual(sorted(map(key, shard["windows"]), key=str), sorted(map(key, doc["windows"]), key=str))

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
