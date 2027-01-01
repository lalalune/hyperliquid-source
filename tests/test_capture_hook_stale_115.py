"""The capture hook must copy only objects this rustc invocation wrote.

_collect took every .o/.rlib with mtime >= began-1, re-copying the
previous invocation's last-second objects under a fresh count-based
name (which two concurrent collectors could also collide on).
"""
import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "research/work-items/RE-002-i11364-staking-unwind-115/capture/sitecustomize.py"
ELF = b"\x7fELF" + bytes(12) + b"\x01\x00\x3e\x00"


class HookStaleTest(unittest.TestCase):
    def test_previous_invocation_object_not_recopied(self):
        saved = (subprocess.run, subprocess.call,
                 subprocess.check_call, subprocess.check_output)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, dest = tmp / "out", tmp / "caps"
            out.mkdir(); dest.mkdir()
            (out / "stale.o").write_bytes(ELF + b"stale")
            fake = tmp / "rustc"
            fake.write_bytes(b"#!/bin/sh\nprintf '\\177ELF\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000"
                             b"\\001\\000\\076\\000fresh' > \"$1/new.o\"\n")
            fake.chmod(0o755)
            os.environ["UNWIND_CAPTURE"] = str(dest)
            os.environ["UNWIND_CAPTURE_STOP"] = ""
            try:
                spec = importlib.util.spec_from_file_location("capture_hook", HOOK)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                # _folders reads --out-dir value as a folder; pass out via -o
                subprocess.run([str(fake), str(out), "-o", str(out / "foo")],
                               check=True, cwd=out)
            finally:
                (subprocess.run, subprocess.call,
                 subprocess.check_call, subprocess.check_output) = saved
                os.environ.pop("UNWIND_CAPTURE", None)
            got = sorted(p.read_bytes() for p in sorted(dest.glob("*.o")))
            self.assertEqual(got, [ELF + b"fresh"])


if __name__ == "__main__":
    unittest.main()
