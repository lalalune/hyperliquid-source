"""RE-002 #3906: JSON map key read as a date wrapper, 0x2c7f890 of node #115.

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
        (keep / "linker").write_text(KEEP, encoding="utf-8")
        (keep / "linker").chmod(0o755)
        flags = [f"-Clinker={keep}/linker", "-Csymbol-mangling-version=v0", "-Awarnings",
                 f"--remap-path-prefix={v.ROOT}=/w", *(x for c in cfg for x in ("--cfg", c))]
        env = dict(os.environ, CARGO_HOME=f"{tmp}/home", KEEP=str(keep), CARGO_TARGET_DIR=f"{tmp}/target",
                   CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
        r = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
                           cwd=HERE / "harness/app", env=env, capture_output=True, text=True)
        v.fp.check(r.returncode == 0, "cargo failed: " + r.stderr[-1500:])
        v.fp.check(not (Path(tmp) / "home/registry").exists(), "a registry crate was used")
        objs = [o.read_bytes() for o in sorted(keep.glob("date_key-*.rcgu.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in v.named(v.fp.Obj(o)).functions()
                if "6MapKey" in f[0]]


DOCUMENT = v.document


def document(recs, blob):
    """The shared record with the settings of this packet's cargo build (harness/app/Cargo.toml)."""
    return dict(DOCUMENT(recs, blob), flags=["cargo build --release --target " + TRIPLE, *v.fp.FLAGS[:3], "-Csymbol-mangling-version=v0",
                                             "-Awarnings", "-Clto=thin", "-Ccodegen-units=4"])


v.HERE, v.__doc__, v.build, v.document = HERE, __doc__, build, document
v.WINDOWS = [dict(va=0x2c7f890, symbol=r"(3Day|9NaiveDate)\w+11Deserialize11deserialize\w+10serde_json2de6MapKey", callees={
    r"7StrRead\w+9parse_str": 0x5c56b60, r"6chrono6format\w+14parse_internal": 0x1620be0,
    r"6Parsed13to_naive_date": 0x1627430, r"5Error\w+6custom": 0x2e321a0})]
v.ALSO = []
v.CONTROLS = [("the map key is the date itself", ["neg_plain_key"], (0x2c7f890,))]
v.BITS = [(0, 0), (0x17, 3), (0x44, 1), (0x59, 5), (0x90, 7), (0x13e, 2), (0x16e, 4), (0x188, 6)]

if __name__ == "__main__":
    v.main()
