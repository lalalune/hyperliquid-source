"""Derived Clone of the Action enum of node #115 (issue 3912)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-action-clone"


class ActionClone(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
            want, name = line.split("  ", 1)
            self.assertNotIn("target", Path(name).parts, name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "clones.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(EXPECT, run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text(encoding='utf-8'))
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text(encoding='utf-8'))["windows"]
        stored = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        for row, w in zip(rows, stored):
            self.assertEqual((row["component"], row.get("dependency")), (w["component"], w["dependency"]))


EXPECT = "8 windows 15997 bytes 15121 raw-equal 6 bodies"

if __name__ == "__main__":
    unittest.main()
