"""Windows naming clap 4 types carry the stand-in prefix: #115 links only clap 2.x (Refs 11389)."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-clap4-stand-in-labels"


class Clap4StandInLabels115Test(unittest.TestCase):
    def test_labels_and_evidence(self):
        done = subprocess.run([sys.executable, str(PACKET / "relabel.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
        for s in ("clap_builder", "clap_lex", "clap_derive"):
            self.assertRegex(done.stdout, "string %s +0\n" % s)
        self.assertIn(" 0 without the stand-in prefix", done.stdout)


if __name__ == "__main__":
    unittest.main()
