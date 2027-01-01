"""re-001-foundation-spot-bytes-28199c0-compare-spot-manual-argv-unknown: an unknown/extra argument must refuse, not run."""
import shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-foundation-spot-bytes-28199c0/compare_spot.py'
class RegressionTests(unittest.TestCase):
    def test_unknown_argv_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "compare_spot.py"
            shutil.copyfile(TARGET, script)
            r = subprocess.run([sys.executable, str(script)] + ['arg1', '--bogus'], capture_output=True, text=True, cwd=td, timeout=60)
            self.assertEqual(r.returncode, 2)
            self.assertIn("usage", r.stderr.lower())
if __name__ == "__main__":
    unittest.main()
