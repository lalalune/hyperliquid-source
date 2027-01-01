"""re-001-agent-approve-3be8990-build-sh-manual-argv-unknown: an unknown/extra argument must refuse, not run the full build."""
import os, shutil, subprocess, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-agent-approve-3be8990/build.sh'
class RegressionTests(unittest.TestCase):
    def test_unknown_argv_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            deep = td / "x" / "y" / "z"
            deep.mkdir(parents=True)
            script = deep / "build.sh"
            shutil.copyfile(TARGET, script)
            stub_tmp = td / "stubtmp"
            (stub_tmp / "slot" / "probe" / "src").mkdir(parents=True)
            bindir = td / "bin"
            bindir.mkdir()
            for tool in ("cp", "sed", "cat", "python3", "cargo", "tail"):
                stub = bindir / tool
                stub.write_text("#!/bin/sh\nexit 0\n")
                stub.chmod(0o755)
            for tool in ("bash", "mktemp"):
                stub = bindir / tool
                stub.write_text("#!/bin/sh\necho \"$STUB_TMP\"\n")
                stub.chmod(0o755)
            env = dict(os.environ, PATH=str(bindir) + os.pathsep + "/usr/bin:/bin",
                       STUB_TMP=str(stub_tmp))
            r = subprocess.run(["/bin/bash", str(script), "--check"],
                               capture_output=True, text=True, cwd=td, env=env, timeout=60)
            self.assertEqual(r.returncode, 2)
if __name__ == "__main__":
    unittest.main()
