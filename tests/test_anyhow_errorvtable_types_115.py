"""anyhow ErrorVTables 0x640a500/0x640a530/0x640a560 of node 115 name their E, and the slot labels say so (Refs 11389)."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-anyhow-errorvtable-types"


class AnyhowErrorVTableTypes115Test(unittest.TestCase):
    def test_types_and_labels(self):
        for script in ("types.py", "relabel.py"):
            done = subprocess.run([sys.executable, "-B", "-P", str(PACKET / script), "--check"],
                                  capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(done.returncode, 0, done.stderr + done.stdout)
        text = (PACKET / "types.json").read_text()
        for e in ("hyper::error::Error", "http::error::Error", "url::parser::ParseError"):
            self.assertIn(e, text)


if __name__ == "__main__":
    unittest.main()
