"""anyhow no_backtrace copy 0x16d4500 is raw-equal and sits in five ErrorVTable slots of node 115 (Refs 11389)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-anyhow-no-backtrace-slots"


class AnyhowNoBacktraceSlots115Test(unittest.TestCase):
    def test_verify_and_registry(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "match.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(done.stdout, (PACKET / "offline.log").read_text())
        self.assertIn("1 window, 3 bytes, 3 raw-equal bytes, 5 ErrorVTables", done.stdout)
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
        mine = [w for w in reg if w["id"].startswith("node115-i11389-anyhow-no-backtrace-")]
        self.assertEqual([(w["start"], w["end"]) for w in mine], [(0x16D4500, 0x16D4503)])
        self.assertEqual(mine[0]["dependency"], "vendored-crates")


if __name__ == "__main__":
    unittest.main()
