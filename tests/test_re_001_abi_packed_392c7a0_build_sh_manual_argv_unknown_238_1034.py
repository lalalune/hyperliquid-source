"""re-001-abi-packed-392c7a0-build-sh-manual-argv-unknown: a third argument must refuse before any build side effect."""
import os, shutil, subprocess, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-abi-packed-392c7a0/build.sh'
class RegressionTests(unittest.TestCase):
    def test_extra_argv_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            script = td / "build.sh"
            shutil.copyfile(TARGET, script)
            out = td / "out"
            r = subprocess.run(["/bin/bash", str(script), str(td / "src"), str(out), "--check"],
                               capture_output=True, text=True, cwd=td, timeout=60)
            self.assertEqual(r.returncode, 2)
            self.assertFalse(out.exists())
if __name__ == "__main__":
    unittest.main()
