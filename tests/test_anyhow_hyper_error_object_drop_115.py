"""anyhow object_drop::<hyper::Error> 0x16bf930 qualifies against node 115 (Refs 11389)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-anyhow-hyper-error-object-drop"


class AnyhowHyperErrorObjectDrop115Test(unittest.TestCase):
    def test_verify_and_registry(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "match.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr)
        log_lines = (PACKET / "offline.log").read_text().splitlines()
        out_lines = done.stdout.splitlines()
        self.assertTrue(out_lines)
        self.assertTrue(any(log_lines[i:i + len(out_lines)] == out_lines for i in range(len(log_lines) - len(out_lines) + 1)))
        self.assertIn("1 new window(s), 248 bytes, 0 raw-equal bytes", done.stdout)
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
        mine = [w for w in reg if w["id"].startswith("node115-i11389-anyhow-hyper-objdrop-")]
        self.assertEqual([(w["start"], w["end"]) for w in mine], [(0x16BF930, 0x16BFA28)])
        self.assertEqual(mine[0]["dependency"], "vendored-crates")


if __name__ == "__main__":
    unittest.main()
