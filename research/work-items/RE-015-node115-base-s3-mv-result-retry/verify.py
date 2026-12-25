"""RE-015 #3906: base::shell s3 mv 0x154a8a0 of node #115.

  verify.py --check       committed body against the target FDE, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean rustc 1.95.0 builds, each under an empty CARGO_HOME, both equal to
                          the committed outputs; source controls that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The build and the checks are those of RE-009-i3910-storage-dec24-shell-files, run on this packet's harness. Only the
rustc call differs: it names the Linux target and never links, so the rebuild also runs on other hosts.
The target is parsed as data and never executed. The body stays unlinked: destinations are checked, not placed.
"""
import importlib.util
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "shell_files_verify", HERE.parent / "RE-009-i3910-storage-dec24-shell-files/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def rustc(tmp, edition, *args):
    args = [a for a in map(str, args) if not a.startswith("-Clink-arg=")]
    cmd = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "-Clinker=true", f"--edition={edition}",
           *v.fp.FLAGS[1:], *args]
    r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    v.fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


v.HERE, v.__doc__, v.rustc = HERE, __doc__, rustc
v.WINDOWS = [dict(va=0x154a8a0, symbol=r"5shell5s3_mv$", callees={
    **v.FREE, r"5shell11aws_profile$": 0x154abf0, r"6Quoter4join": 0x15b0450, r"11sleep_retry11sleep_retry": 0x1561970,
    r"5ErrorINt\w+7convert4FromNt\w+5shlex10QuoteErrorE4from": 0x14cca10})]
# Equal in the same build; registered by other packets, so compared here and not registered.
v.ALSO = [dict(va=0x1535fd0, symbol=r"5Shell10wait_inner$")]
v.CONTROLS = [("the helper matches on the result instead of using ?", ["neg_match"], (0x154a8a0,)),
              ("the caller unwraps the result", ["neg_method"], (0x154a8a0,)),
              ("the shell bound by its own statement", ["neg_split"], (0x154a8a0,))]
v.BITS = [(0, 0), (0x0d, 3), (0x20, 1), (0x48, 5), (0x70, 7), (0xde, 2), (0xef, 4), (0x120, 6)]

if __name__ == "__main__":
    v.main()
