"""Pair setter 0x2bf2a60 / 0x54cf1b0 and Vec collect 0x234d370 / 0x5b97860 in node 115 (issue 3920)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-dex-pair-target-collect"


class PairSetter(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "build.py"), "--verify"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("4 windows 3000 bytes 2763 raw-equal", run.stdout)
        self.assertIn("0x234d370 975 foundation 945 qualified", run.stdout)
        self.assertIn("0x5b97860 975 foundation 948 qualified", run.stdout)
        self.assertIn("0x2bf2a60 525 dex-registry 434 differs", run.stdout)
        self.assertIn("0x54cf1b0 525 dex-registry 436 differs", run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        self.assertEqual({w["start"]: w.get("dependency") for w in rows},
                         {0x234d370: "rust-alloc", 0x5b97860: "rust-alloc", 0x2bf2a60: None, 0x54cf1b0: None})


if __name__ == "__main__":
    unittest.main()
