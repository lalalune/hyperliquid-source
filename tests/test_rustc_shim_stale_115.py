"""The shim must capture only objects this rustc invocation wrote.

It copied every .o in the output folder with mtime >= start-1 (and
deleted every such .bc), so a previous invocation's last-second files
in the same folder were captured as this invocation's, and its .bc
was removed.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHIM = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-w3/rustc_shim.py"


class ShimStaleTest(unittest.TestCase):
    def test_previous_invocation_files_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, caps = tmp / "out", tmp / "caps"
            out.mkdir(); caps.mkdir()
            (out / "stale.o").write_bytes(b"stale-object")
            (out / "stale.bc").write_bytes(b"stale-bitcode")
            fake = tmp / "fake-rustc"
            fake.write_text("#!/bin/sh\nprintf fresh-object > \"$FAKE_OUT/new.o\"\n")
            fake.chmod(0o755)
            env = dict(os.environ, REAL_RUSTC=str(fake), CAPDIR=str(caps),
                       FAKE_OUT=str(out))
            r = subprocess.run([sys.executable, str(SHIM), "--crate-name", "foo",
                                "--out-dir", str(out), "-o", str(out / "foo")],
                               env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(sorted(p.read_bytes() for p in sorted(caps.glob("*.o"))),
                             [b"fresh-object"])
            self.assertTrue((out / "stale.bc").exists())


if __name__ == "__main__":
    unittest.main()
