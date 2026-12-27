"""RE-001 #3906: drop glue of a two-sided book, 0x26a8e10 and 0x26b6d70 of node #115.

  verify.py --check       committed bodies against the target FDEs, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean offline cargo builds (rustc 1.95.0), each under an empty CARGO_HOME, both
                          equal to the committed outputs; a source control that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The checks are those of RE-009-i3910-storage-dec24-shell-files. All crates come from this packet or from src/*/vendor.
The program is never linked. The target is parsed as data and never executed. The bodies stay unlinked:
destinations are checked, not placed.
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile

EXPECTED_OFFLINE_LOG_SHA256 = '0149002d06d47e6967c043a256a0155fe8f001a1b95e986ae5890db84ffbf166'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
    raise AssertionError('offline.log exact mismatch')


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "shell_files_verify", HERE.parent / "RE-009-i3910-storage-dec24-shell-files/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
TRIPLE = "x86_64-unknown-linux-gnu"


# Stands in for the linker: it keeps the optimized objects of the program and links nothing.
KEEP = """#!/bin/sh
for a; do case "$a" in *.rcgu.o) cp "$a" "$KEEP/" ;; esac; done
"""


def build(cfg):
    with tempfile.TemporaryDirectory() as tmp:
        keep = Path(tmp) / "keep"
        keep.mkdir()
        (keep / "linker").write_text(KEEP)
        (keep / "linker").chmod(0o755)
        flags = [f"-Clinker={keep}/linker", "-Csymbol-mangling-version=v0", "-Awarnings",
                 f"--remap-path-prefix={v.ROOT}=/w", *(x for c in cfg for x in ("--cfg", c))]
        env = dict(os.environ, CARGO_HOME=f"{tmp}/home", KEEP=str(keep), CARGO_TARGET_DIR=f"{tmp}/target",
                   CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
        r = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
                           cwd=HERE / "harness/app", env=env, capture_output=True, text=True)
        v.fp.check(r.returncode == 0, "cargo failed: " + r.stderr[-1500:])
        v.fp.check(not (Path(tmp) / "home/registry").exists(), "a registry crate was used")
        objs = [o.read_bytes() for o in sorted(keep.glob("book_drop-*.rcgu.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in v.named(v.fp.Obj(o)).functions()
                if "9book_drop4Book" in f[0]]


GLUE = r"13drop_in_place"
SHARED = {
    r"VecDequeTyNt\w+5LevelE\w+4Drop4drop": 0x24fa0d0, r"IntoItery\w+9TreeLevelE\w+4Drop4drop": 0x2480ed0,
    GLUE + r"\w+6BucketyNt\w+10UserOrdersEEB": 0x22fa200, GLUE + r"\w+8IndexMapyyI": 0x26ab080,
    GLUE + r"\w+3VecINt\w+6BucketyNt\w+10UserOrdersEE": 0x26aa900, GLUE + r"\w+8IndexMapyNt\w+10UserOrdersEEB": 0x26b1910,
    GLUE + r"Nt\w+4SlabE": 0x26a8d60, r"16panic_in_cleanup": 0x1680cab, r"24panic_const_add_overflow$": 0x1681da0,
    r"^_rjem_sdallocx$": 0x635de30}
SIDE, WIDE = GLUE + r"\w+5L1MapyNt\w+5LevelNt\w+9TreeLevelEE", GLUE + r"\w+5L1MapAyj3_Nt\w+4WideEE"
WIDE_ROWS, WIDE_TREE = r"VecDequeTAyj3_Nt\w+4WideE\w+4Drop4drop", r"8BTreeMapAyj3_Nt\w+4WideE\w+4Drop4drop"
DOCUMENT = v.document


def document(recs, blob):
    """The shared record with the settings of this packet's cargo build (harness/app/Cargo.toml)."""
    return dict(DOCUMENT(recs, blob), flags=["cargo build --release --target " + TRIPLE, *v.fp.FLAGS[:3], "-Csymbol-mangling-version=v0",
                                             "-Awarnings", "-Clto=thin", "-Ccodegen-units=16"])


v.HERE, v.__doc__, v.build, v.document = HERE, __doc__, build, document
BOOK = r"^_RINv\w+4core3ptr13drop_in_placeNtCs\w+9book_drop4BookEB\w+$"
v.WINDOWS = [
    dict(va=0x26a8e10, symbol=BOOK, callees={
        **SHARED, SIDE: 0x26a92e0, WIDE: 0x26aadf0, WIDE_ROWS: 0x24fc560, WIDE_TREE: 0x247dc00}),
    dict(va=0x26b6d70, symbol=BOOK, callees={
        **SHARED, SIDE: 0x26b7240, WIDE: 0x26aad80, WIDE_ROWS: 0x24fb750, WIDE_TREE: 0x2471170})]
v.ALSO = []
v.CONTROLS = [("the vectors of an order show their niche", ["neg_plain_vectors"], (0x26a8e10, 0x26b6d70)),
              ("a tree level with a small drop", ["neg_small_leaf"], (0x26a8e10, 0x26b6d70))]
v.BITS = [(0, 0), (0x17, 3), (0x44, 1), (0x130, 5), (0x1f0, 7), (0x2ac, 2), (0x3a4, 4), (0x470, 6)]

if __name__ == "__main__":
    v.main()
