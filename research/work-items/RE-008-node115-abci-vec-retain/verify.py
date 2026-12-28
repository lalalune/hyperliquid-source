#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 Vec::retain body at 0x3d98540 (sole caller 0x3bec320).

The element is a 0x148-byte row: 16 Copy bytes, then an enum whose variant index is a niche in its
first u64 (from 0x86, dataful variant 20). The closure keeps variants 57 and 71; others are dropped
by an out-of-line drop_in_place::<E> (0x3d8e910) that can unwind. Types are layout-equivalent models.

Uses the batch-1 rlib verifier with -Crelocation-model=pic, a deterministic double build,
and byte/destination/source negative controls.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require

PLT32, GOTPCREL = base.PLT32, base.GOTPCREL
FLAGS = [
    "--edition=2024",
    "--crate-type=rlib",
    "--crate-name=p",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Crelocation-model=pic",
]

DROP_E = 0x3D8E910
MEMCPY = 0x64DF508
MEMMOVE = 0x64DF568
UNWIND = 0x63F0A50

TRIGGERS = dict(
    retain_kept_variants="vec_retain_row148",
)

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = dict(
    vec_retain_row148=(0x3D98540, 0x3D98658, [
        (0x6E, PLT32, "drop_in_place", DROP_E, "drop_in_place of the removed element enum (first pass)"),
        (0x89, GOTPCREL, "memcpy", MEMCPY, "memcpy of a kept 0x148-byte row into the hole"),
        (0xC1, PLT32, "drop_in_place", DROP_E, "drop_in_place of the removed element enum (shifting pass)"),
        (0x105, GOTPCREL, "memmove", MEMMOVE, "memmove of the unprocessed tail on unwind (BackshiftOnDrop)"),
        (0x114, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
)

base.SOURCE_CONTROLS = [
    ("vec_retain_row148", "matches!(a.2, E::V57(..) | E::V71(..))", "matches!(a.2, E::V58(..) | E::V71(..))"),
    ("vec_retain_row148", "pub pad: [u64; 35],", "pub pad: [u64; 34],"),
    ("vec_retain_row148", "    K133 = 133,", "    K133 = 133,\n    K134 = 134,"),
]


def check_bindings(name, target, relocations):
    """Every compiler relocation must have the planned kind, callee and target destination."""
    start, _, plan = base.FUNCTIONS[name]
    require(len(relocations) == len(plan), f"{name} relocation count")
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, plan):
        require((at, kind, addend) == (offset, want, -4) and fragment in symbol, f"{name} relocation")
        if kind == PLT32:
            require(target[at - 1] == 0xE8, f"{name} opcode")
        else:
            require(target[at - 2:at] == b"\xff\x15", f"{name} opcode")
        require(start + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination")


def build(source):
    """Build the rlib and resolve the Vec::retain called by the trigger function."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source, encoding="utf-8")
        subprocess.run(
            ["rustc", "+1.95.0", *FLAGS, "probe.rs", "-o", "libp.rlib"],
            cwd=folder, check=True, capture_output=True, text=True,
        )
        objects = [base.Object(m) for m in base.members((folder / "libp.rlib").read_bytes())]
    funcs = dict()
    for obj in objects:
        for sym in obj.symbols:
            name = sym[0] if isinstance(sym, tuple) else sym
            if name in TRIGGERS or "6retain17h" in name:
                res = obj.function(name)
                if res is not None:
                    funcs[name] = res
    found = dict()
    for trig, logical in TRIGGERS.items():
        require(trig in funcs, f"missing trigger {trig}")
        rt = [s for _, _, _, s in funcs[trig][1] if "6retain17h" in s]
        require(len(rt) == 1 and rt[0] in funcs, f"{trig}: retain callee {rt}")
        found[logical] = funcs[rt[0]]
    return found


base.build = build
base.check_bindings = check_bindings

if __name__ == "__main__":
    base.main()
