"""RE-002 #3906: set of (u8, u64) pairs read from a JSON array, 0x3fc1c70 of node #115.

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
        objs = [o.read_bytes() for o in sorted(keep.glob("pair_set-*.rcgu.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in v.named(v.fp.Obj(o)).functions()
                if "15deserialize_seq" in f[0]]


DOCUMENT = v.document


def document(recs, blob):
    """The shared record with the settings of this packet's cargo build (harness/app/Cargo.toml)."""
    return dict(DOCUMENT(recs, blob), flags=["cargo build --release --target " + TRIPLE, *v.fp.FLAGS[:3], "-Csymbol-mangling-version=v0",
                                             "-Awarnings", "-Clto=thin", "-Ccodegen-units=4"])


v.HERE, v.__doc__, v.build, v.document = HERE, __doc__, build, document
GLUE = r"13drop_in_place"
v.WINDOWS = [dict(va=0x3fc1c70, symbol=r"7StrRead\w+15deserialize_seq\w+8BTreeSetpE\w+10SeqVisitorThyEE", callees={
    r"7StrReadE10peek_error": 0x3ef1a90, r"9SeqAccess\w+16has_next_element": 0x3f4cb30, r"7StrReadE7end_seq": 0x3ef3560,
    r"11PhantomDatahE\w+15DeserializeSeed11deserialize": 0x3f86140, r"18deserialize_number\w+5implsy": 0x3ef2dc0,
    r"14invalid_length": 0x45a8f80, r"17peek_invalid_type": 0x3ef2ab0, r"5Error12fix_position": 0x4671240,
    r"11VacantEntryThyE\w+12insert_entry": 0x3711350, r"8BTreeMapThyE\w+4Drop4drop": 0x392d9f0,
    GLUE + r"\w+2io5error5ErrorE": 0x3f38b20, GLUE + r"\w+6ResultI\w+8BTreeSetThyE": 0x3f27a20, GLUE + r"\w+6ResultThyE": 0x3f1aa60,
    r"16panic_in_cleanup": 0x1680cab, r"24panic_const_add_overflow$": 0x1681da0, r"24panic_const_sub_overflow$": 0x1681e40,
    r"^_rjem_sdallocx$": 0x635de30})]
v.ALSO = []
v.CONTROLS = [("a single place drops an I/O error", ["neg_one_error_drop"], (0x3fc1c70,)),
              ("the set is also read inside a map", ["neg_nested"], (0x3fc1c70,))]
v.BITS = [(0, 0), (0x17, 3), (0x72, 1), (0x130, 5), (0x1f0, 7), (0x2ac, 2), (0x4a0, 4), (0x610, 6)]

if __name__ == "__main__":
    v.main()
