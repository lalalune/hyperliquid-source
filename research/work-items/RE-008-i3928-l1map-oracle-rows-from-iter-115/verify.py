#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 L1Map::from_iter at 0x3bcb6c0 (collect form).

The rows are the oracle-kind rows of RE-007-node115-oracle-kind-rows: a 16-byte Key and a 40-byte
Value, one row per OracleKind, produced by Vec::from_iter 0x3db4e40 (registered by that packet).
The L1Map source is the one from RE-008-node115-l1map-from-iter-batch-26.

Uses the batch-1 rlib verifier with -Crelocation-model=pic, a deterministic double build,
R_X86_64_RELATIVE GOT slot checks, and byte/destination/source negative controls.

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
SDALLOCX = 0x64DF4A0
PANIC_CLEANUP = 0x64DF4C0
UNWIND = 0x63F0A50

FLAGS = [
    "--edition=2024",
    "--crate-type=rlib",
    "--crate-name=p",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Crelocation-model=pic",
]

SLOTS = dict([
    (SDALLOCX, 0x635DE30),
    (0x64E9278, 0x36F2C30),
])

TRIGGERS = dict(
    trigger_oracle_rows="from_iter_oracle_rows",
)

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = dict(
    from_iter_oracle_rows=(0x3BCB6C0, 0x3BCB806, [
        (0x24, PLT32, "spec_from_iter", 0x3DB4E40, "Vec::from_iter of the oracle kind rows (RE-007)"),
        (0x4C, PLT32, "dedup_by", 0x3D9B0C0, "Vec::dedup_by"),
        (0x8A, PLT32, "BTreeMap", 0x388BF90, "BTreeMap::from_iter"),
        (0xC4, PLT32, "shrink_to", 0x4564770, "VecDeque::shrink_to"),
        (0xF3, PLT32, "insertion_sort_shift_left", 0x436D300, "insertion_sort_shift_left"),
        (0x103, GOTPCREL, "driftsort_main", 0x64E9278, "driftsort_main"),
        (0x13A, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x142, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
)

base.SOURCE_CONTROLS = [
    ("from_iter_oracle_rows", "        if vec.len() > 64 {", "        if vec.len() > 32 {"),
    ("from_iter_oracle_rows", "pub struct Value {\n    pub a: Option<u64>,", "pub struct Value {\n    pub z: Option<u64>,\n    pub a: Option<u64>,"),
]


def check_bindings(name, target, relocations):
    """Every compiler relocation must have the planned kind, callee and target destination.

    GOTPCREL fields sit either in call [rip+slot] (ff 15) or in mov reg, [rip+slot] (8b /r).
    """
    start, _, plan = base.FUNCTIONS[name]
    require(len(relocations) == len(plan), f"{name} relocation count")
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, plan):
        require((at, kind, addend) == (offset, want, -4) and fragment in symbol, f"{name} relocation")
        if kind == PLT32:
            require(target[at - 1] == 0xE8, f"{name} opcode")
        else:
            require(target[at - 2:at] == b"\xff\x15" or target[at - 2] == 0x8B, f"{name} opcode")
        require(start + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination")


def build(source):
    """Build the rlib and resolve each L1Map::from_iter through the single call in its trigger."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source)
        subprocess.run(
            ["rustc", "+1.95.0", *FLAGS, "probe.rs", "-o", "libp.rlib"],
            cwd=folder, check=True, capture_output=True, text=True,
        )
        objects = [base.Object(m) for m in base.members((folder / "libp.rlib").read_bytes())]
    funcs = dict()
    for obj in objects:
        for sym in obj.symbols:
            name = sym[0] if isinstance(sym, tuple) else sym
            if name in TRIGGERS or ("L1Map" in name and "from_iter" in name):
                res = obj.function(name)
                if res is not None:
                    funcs[name] = res
    found = dict()
    for trig, logical in TRIGGERS.items():
        require(trig in funcs, f"missing trigger {trig}")
        callees = [s for _, _, _, s in funcs[trig][1] if "L1Map" in s and "from_iter" in s]
        require(len(callees) == 1, f"{trig}: expected 1 from_iter callee, got {callees}")
        require(callees[0] in funcs, f"missing callee {callees[0]}")
        found[logical] = funcs[callees[0]]
    require(len(set(id(v) for v in found.values())) == len(TRIGGERS), "duplicate from_iter symbol")
    return found


def check_slots():
    """Verify every R_X86_64_RELATIVE GOT slot the bodies load through."""
    node = base.Node()
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"GOT slot {slot:#x}")


base.build = build
base.check_bindings = check_bindings

if __name__ == "__main__":
    check_slots()
    base.main()
