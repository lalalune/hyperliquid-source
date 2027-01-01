"""re-001-foundation-map-seq-281aa80-annotation-sh-manual-argv-unknown: an unknown/extra argument must refuse, not run the full build."""
import os, shutil, subprocess, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-foundation-map-seq-281aa80/annotation.sh'
class RegressionTests(unittest.TestCase):
    def test_unknown_argv_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            script = td / "annotation.sh"
            shutil.copyfile(TARGET, script)
            stub_tmp = td / "stubtmp"; stub_tmp.mkdir()
            bindir = td / "bin"; bindir.mkdir()
            for tool in ("cargo","cp","sed","cat","mkdir","python3","tail","ln","rm","mv","chmod","touch","ls","grep","awk","head","install","tar","git","rustc","find","xargs","sort","diff","cmp","sha256sum","sleep","taskset"):
                stub = bindir / tool; stub.write_text("#!/bin/sh\nexit 0\n"); stub.chmod(0o755)
            for tool in ("bash","mktemp"):
                stub = bindir / tool; stub.write_text("#!/bin/sh\necho \"$STUB_TMP\"\n"); stub.chmod(0o755)
            stub = bindir / "dirname"; stub.write_text("#!/bin/sh\necho .\n"); stub.chmod(0o755)
            stub = bindir / "realpath"; stub.write_text("#!/bin/sh\necho \"$1\"\n"); stub.chmod(0o755)
            env = dict(os.environ, PATH=str(bindir) + os.pathsep + "/usr/bin:/bin", STUB_TMP=str(stub_tmp))
            r = subprocess.run(["/bin/bash", str(script)] + ['arg1', 'arg2', '--check'], capture_output=True, text=True, cwd=td, env=env, timeout=60)
            self.assertEqual(r.returncode, 2)
            self.assertIn("usage", r.stderr.lower())
if __name__ == "__main__":
    unittest.main()
