"""RE-001 #3906: drop of a vector of rows, 0x2327610 of node #115.

  verify.py --check       committed body against the target FDEs, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean offline cargo builds (rustc 1.95.0), each under an empty CARGO_HOME, both
                          equal to the committed outputs; a source control that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The checks are those of RE-009-i3910-storage-dec24-shell-files. All crates come from this packet or from src/*/vendor.
The program is never linked. The target is parsed as data and never executed. The body stays unlinked:
destinations are checked, not placed.
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile

EXPECTED_OFFLINE_LOG_EXACT = ['OK 0x2327610 500 B, 472 non-relocation bytes equal, 474 raw-equal, 7 relocations', '    offset=64 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=221 destination=0x24495b0 registered=node115-w20-sysroot-mono-24495b0', '    offset=247 destination=0x24495b0 registered=node115-w20-sysroot-mono-24495b0', '    offset=456 destination=0x230d290 registered=node115-w20-unattributed-a-230d290', '    offset=477 destination=0x230f200 registered=node115-dcopy-230f200', '    offset=490 destination=0x63f0a50 registered=None', '    offset=496 destination=0x64df4c0 got=0x1680cab registered=node115-std-1680cab', 'CHECK OK: {"windows": 1, "bytes": 500, "relocations": 7}', 'NEGATIVE 0x2327610 bit 0 at +0x0 rejected: FAIL: 0x2327610: non-relocation differences at [0]', 'NEGATIVE 0x2327610 bit 3 at +0x17 rejected: FAIL: 0x2327610: non-relocation differences at [23]', 'NEGATIVE 0x2327610 bit 1 at +0x34 rejected: FAIL: 0x2327610: non-relocation differences at [52]', 'NEGATIVE 0x2327610 bit 5 at +0x79 rejected: FAIL: 0x2327610: non-relocation differences at [121]', 'NEGATIVE 0x2327610 bit 7 at +0xc8 rejected: FAIL: 0x2327610: non-relocation differences at [200]', 'NEGATIVE 0x2327610 bit 2 at +0x120 rejected: FAIL: 0x2327610: non-relocation differences at [288]', 'NEGATIVE 0x2327610 bit 4 at +0x195 rejected: FAIL: 0x2327610: non-relocation differences at [405]', 'NEGATIVE 0x2327610 bit 6 at +0x1d8 rejected: FAIL: 0x2327610: non-relocation differences at [472]', 'NEGATIVE relocation shifted by one byte rejected: FAIL: 0x2327610: non-relocation differences at [64]', 'SELF-TEST OK: 8 bit controls, 5 E8/E9 destinations at FDE starts', 'NEGATIVE source control (an entry owns two strings) 0x2327610 rejected: FAIL: 0x2327610: compiled 116 B, FDE 500 B', 'NEGATIVE source control (no vector code beside the drop) 0x2327610 rejected: FAIL: 0x2327610: compiled 116 B, FDE 500 B', 'REBUILD OK: two identical builds, 0 registry crates']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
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
        objs = [o.read_bytes() for o in sorted(keep.glob("row_drop-*.rcgu.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in v.named(v.fp.Obj(o)).functions()
                if "4Drop4drop" in f[0] and "3RowE" in f[0]]


DOCUMENT = v.document


def document(recs, blob):
    """The shared record with the settings of this packet's cargo build (harness/app/Cargo.toml)."""
    return dict(DOCUMENT(recs, blob), flags=["cargo build --release --target " + TRIPLE, *v.fp.FLAGS[:3], "-Csymbol-mangling-version=v0",
                                             "-Awarnings", "-Clto=thin", "-Ccodegen-units=3"])


v.HERE, v.__doc__, v.build, v.document = HERE, __doc__, build, document
v.WINDOWS = [dict(va=0x2327610, symbol=r"5alloc3vec\w*3VecNtCs\w+3RowE\w+4Drop4drop", callees={
    r"8IntoIter\w+6String\w+10dying_next": 0x24495b0, r"13drop_in_place\w+3VecNtCs\w+5EntryEE": 0x230d290,
    r"13drop_in_placeNtCs\w+3RowE": 0x230f200, r"16panic_in_cleanup": 0x1680cab, r"^_rjem_sdallocx$": 0x635de30})]
v.ALSO = []
v.CONTROLS = [("an entry owns two strings", ["neg_two_names"], (0x2327610,)),
              ("no vector code beside the drop", ["neg_no_vector_code"], (0x2327610,))]
v.BITS = [(0, 0), (0x17, 3), (0x34, 1), (0x79, 5), (0xc8, 7), (0x120, 2), (0x195, 4), (0x1d8, 6)]

if __name__ == "__main__":
    v.main()
