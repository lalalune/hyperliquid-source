"""RE-001 #3906: node #115 production-monitor watch list, two identical 255-byte FDEs (0x1565360, 0x1568840).

  rebuild.py --check       compare the committed bodies with the target FDEs and resolve every relocation
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body

Build: jem_shim (16 units), then the model crate as an incremental 16-unit rlib with embedded bitcode,
then a ThinLTO binary. The incremental rlib keeps the IntoIter drop glue out of line, as #115 does
(call to 0x153e360). Bodies stay unlinked; call destinations are read from #115 and checked, not placed.
The target is parsed as data and never executed.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

DROP_INTO_ITER = 0x153e360  # drop_in_place::<vec::IntoIter<Watched>>, shared with the monitor 0x1565f40
BASE = dict(lib="watch.rs", prog="main.rs", units=16, symbol="6Client.*7Monitor7watched$",
            callees={"drop_in_place.*IntoIter": DROP_INTO_ITER, "_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30,
                     "handle_alloc_error": 0x141e251, "raw_vec12handle_error": 0x141e264})
WINDOWS = [dict(BASE, va=0x1565360), dict(BASE, va=0x1568840)]
NEGATIVES = [
    ("non-incremental model rlib (drop glue folded)", dict(BASE, va=0x1565360, cfg=["nonincremental"])),
    ("model rlib in one incremental unit", dict(BASE, va=0x1565360, units=1)),
    ("list returned without the in-place map", dict(BASE, va=0x1565360, cfg=["plain_vec"])),
    ("into_iter().collect() without an adapter", dict(BASE, va=0x1565360, cfg=["collect_only"])),
]


def rustc(cwd, *args):
    r = subprocess.run(["rustc", "+1.95.0", *fp.FLAGS, *map(str, args)], cwd=cwd, capture_output=True, text=True)
    fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def build(harness, w):
    cfg = [c for c in w.get("cfg", []) if c != "nonincremental"]
    cfg = [x for c in cfg for x in ("--cfg", c)]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        inc = [] if "nonincremental" in w.get("cfg", []) else [f"-Cincremental={tmp / 'inc'}"]
        rustc(tmp, "--crate-type=rlib", "--crate-name=jem_shim", "-Ccodegen-units=16", harness / "jem_shim.rs")
        rustc(tmp, "--crate-type=rlib", "--crate-name=watch", "-Cembed-bitcode=yes", f"-Ccodegen-units={w['units']}",
              *inc, *cfg, harness / w["lib"])
        rustc(tmp, "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "-L", tmp,
              "--extern", f"jem_shim={tmp}/libjem_shim.rlib", "--extern", f"watch={tmp}/libwatch.rlib",
              harness / w["prog"])
        out = []
        for o in sorted(tmp.glob("app*.o")):
            b = o.read_bytes()
            if b[:4] == b"\x7fELF":
                out += list(fp.Obj(b).functions())
        return out


if __name__ == "__main__":
    os.environ.setdefault("CARGO_HOME", tempfile.mkdtemp())
    fp.main(__doc__, HERE, WINDOWS, NEGATIVES, build=build)
