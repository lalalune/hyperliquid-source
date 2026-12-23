#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 Vec::dedup_by body called by L1Map::from_par_iter 0x3c6e0e0.

The caller is registered by RE-001-parallel-nested-3c6e0e0 (component foundation). The 56-byte
row is ([u8; 20], L1Map<u64, u64>) as in that packet; the removed value is dropped inline:
deque buffer dealloc, or a BTreeMap IntoIter loop over dying_next 0x3908620 (a registered
rust-alloc window). The probe needs no rayon: dedup_by does not depend on the source iterator.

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

SDALLOCX = 0x64DF4A0
DYING_NEXT = 0x3908620
MEMMOVE = 0x64DF568
UNWIND = 0x63F0A50

TRIGGERS = dict(
    collect="dedup_by_nested_map_row56",
)

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = dict(
    dedup_by_nested_map_row56=(0x3D9BA40, 0x3D9BD62, [
        (0xD6, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc of the inner deque buffer"),
        (0x137, PLT32, "dying_next", DYING_NEXT, "BTreeMap IntoIter dying_next of the inner tree"),
        (0x2A0, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc of the inner deque buffer"),
        (0x2C7, PLT32, "dying_next", DYING_NEXT, "BTreeMap IntoIter dying_next of the inner tree"),
        (0x30B, GOTPCREL, "memmove", MEMMOVE, "memmove of the tail on unwind"),
        (0x31E, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
)

base.SOURCE_CONTROLS = [
    ("dedup_by_nested_map_row56", "pub type Value = L1Map<u64, u64>;", "pub type Value = L1Map<u64, u32>;"),
    ("dedup_by_nested_map_row56", "pub fn it(m: BTreeMap<u64, u64>) -> u64 {\n    m.into_iter().map(|(k, v)| k ^ v).sum()",
     "pub fn it(m: BTreeMap<u64, u32>) -> u64 {\n    m.into_iter().map(|(k, v)| k ^ v as u64).sum()"),
    ("dedup_by_nested_map_row56", "            if a.0 == b.0 {", "            if a.0 == b.0 && std::hint::black_box (true) {"),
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
    """Build the rlib and resolve each Vec::dedup_by through trigger -> L1Map::from_iter -> dedup_by."""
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
            if name in TRIGGERS or "from_iter" in name or "dedup_by" in name:
                res = obj.function(name)
                if res is not None:
                    funcs[name] = res
    found = dict()
    for trig, logical in TRIGGERS.items():
        require(trig in funcs, f"missing trigger {trig}")
        fi = [s for _, _, _, s in funcs[trig][1] if "L1Map" in s and "from_iter" in s]
        require(len(fi) == 1 and fi[0] in funcs, f"{trig}: from_iter callee {fi}")
        dd = [s for _, _, _, s in funcs[fi[0]][1] if "dedup_by" in s]
        require(len(dd) == 1 and dd[0] in funcs, f"{trig}: dedup_by callee {dd}")
        found[logical] = funcs[dd[0]]
    require(len(set(id(v) for v in found.values())) == len(TRIGGERS), "duplicate dedup_by symbol")
    return found


base.build = build
base.check_bindings = check_bindings

if __name__ == "__main__":
    base.main()
