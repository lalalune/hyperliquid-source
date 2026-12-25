"""RE-004 #3908: asset name to asset number 0x46aa760 of node #115.

  verify.py --check       committed body against the target FDE, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean rustc 1.95.0 builds, each under an empty CARGO_HOME, both equal to
                          the committed outputs; source controls that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The checks are those of RE-009-i3910-storage-dec24-shell-files. The build has two crates of this packet and no
dependency. rustc names the Linux target and never links, so the rebuild also runs on other hosts.
The target is parsed as data and never executed. The body stays unlinked: destinations are checked, not placed.
"""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "shell_files_verify", HERE.parent / "RE-009-i3910-storage-dec24-shell-files/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def rustc(tmp, *args):
    r = subprocess.run(["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", *v.fp.FLAGS, *map(str, args)],
                       cwd=tmp, capture_output=True, text=True)
    v.fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def build(cfg):
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        jem = ["--extern", f"jem_shim={tmp}/libjem_shim.rlib"]
        rustc(tmp, "--crate-type=rlib", "--crate-name=jem_shim", HERE / "harness/jem_shim.rs")
        rustc(tmp, "--crate-type=rlib", "--crate-name=l1", "-Ccodegen-units=256", *(x for c in cfg for x in ("--cfg", c)),
              *jem, HERE / "harness/l1/lib.rs")
        rustc(tmp, "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Ccodegen-units=256", "-Csave-temps",
              "-Clinker=true", "-L", tmp, "--extern", f"l1={tmp}/libl1.rlib", *jem, HERE / "harness/main.rs")
        objs = [o.read_bytes() for o in sorted(tmp.glob("*.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in v.named(v.fp.Obj(o)).functions() if "2l15names" in f[0]]


v.HERE, v.__doc__, v.build = HERE, __doc__, build
v.WINDOWS = [dict(va=0x46aa760, symbol=r"5names15asset_from_name$", callees={
    r"^_rjem_malloc$": 0x6355830, r"^_rjem_sdallocx$": 0x635de30, r"12handle_error": 0x141e264})]
v.ALSO = []
v.CONTROLS = [("checked_add instead of overflowing_add", ["neg_checked_add"], (0x46aa760,)),
              ("one comparison for both ranges", ["neg_one_test"], (0x46aa760,)),
              ("one closure for both errors", ["neg_shared_error"], (0x46aa760,))]
v.BITS = [(0, 0), (0x17, 3), (0x44, 1), (0x130, 5), (0x1c0, 7), (0x268, 2), (0x3a4, 4), (0x3cc, 6)]

if __name__ == "__main__":
    v.main()
