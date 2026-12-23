"""Check the three caller slices and the independent Rust model."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3929-reply-tag-callers"


class ReplyTagCallers(unittest.TestCase):
    def test_branches(self):
        output = subprocess.check_output([sys.executable, str(PACKET / "verify.py")], cwd=ROOT)
        self.assertEqual(output, (PACKET / "offline.log").read_bytes())
        self.assertEqual(output.count(b"caller "), 3)
        self.assertTrue(output.endswith(b"rejected mutations 1125\n"))

    def test_argument_offsets(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "model"
            subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--test",
                            str(PACKET / "model.rs"), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)
