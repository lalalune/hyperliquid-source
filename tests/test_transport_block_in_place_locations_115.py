"""RE-012 #3911: the ten other transport functions with u.rs 531:9 emit it at 20 operands; damaged records are refused."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "research/work-items/RE-012-i3911-transport-block-in-place-locations/verify.py"


class BlockInPlaceLocations(unittest.TestCase):
    def run_verify(self, *args):
        done = subprocess.run([sys.executable, "-B", str(VERIFY), *args], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_records_and_controls(self):
        out = self.run_verify("--check", "--self-test")
        self.assertIn("10 windows, 13147 bytes: equal outside", out)
        self.assertIn("0x64375a8 base/src/u.rs 531:9: 6 operands in 3 functions", out)
        self.assertIn("0x649db00 base/src/u.rs 531:9: 14 operands in 7 functions", out)
        self.assertIn("8 of 8 damaged records are refused", out)

    def test_nested_block_comment_does_not_end_the_item(self):
        path = VERIFY.parent / "layout.py"
        spec = importlib.util.spec_from_file_location("transport_layout", path)
        layout = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(layout)
        source = "fn f() { /* outer /* inner */ } still comment */ g(); }"
        self.assertEqual(layout.item(source, 0), len(source))
        self.assertNotIn("still", layout.blank(source)[0])

    def test_only_white_space_moves(self):
        self.assertIn("8 positions in 8 builds hold the matched code", self.run_verify("--sources"))


if __name__ == "__main__":
    unittest.main()
