#!/usr/bin/env python3
"""Rebuild probe.rs and compare two complete #115 Vec::dedup_by bodies called by L1Map::from_iter.

The callers are 0x3bcc840 (96-byte rows, key (address, word)) and 0x3bcbb10 (64-byte rows, unit
key), registered by RE-001-vote-map-3bcbb10. probe.rs is that packet lib.rs with both key
instances in one crate. Each dedup_by keeps the later of equal keys (swap, then drop the removed
row) and drops the removed row value at +0x20 through 0x3d88200, an already registered RE-002
rust-core window. Neither from_iter body is registered again here.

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
UNWIND = 0x63F0A50
MEMMOVE = 0x64DF568
VOTES_DROP = 0x3D88200
ROLE = "drop_in_place of the removed row value (L1Map pair) at +0x20 (RE-002 rust-core window)"

FLAGS = [
    "--edition=2024",
    "--crate-type=rlib",
    "--crate-name=p",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Crelocation-model=pic",
]

TRIGGERS = dict(
    collect_key="dedup_by_vote_key_row96",
    collect_unit="dedup_by_vote_unit_row64",
)

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = dict(
    dedup_by_vote_key_row96=(0x3D98B40, 0x3D98E2C, [
        (0x154, PLT32, "drop_in_place", VOTES_DROP, ROLE),
        (0x27D, PLT32, "drop_in_place", VOTES_DROP, ROLE),
        (0x2D5, GOTPCREL, "memmove", MEMMOVE, "memmove of the tail on unwind"),
        (0x2E8, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    dedup_by_vote_unit_row64=(0x3D9AF80, 0x3D9B0BA, [
        (0x76, PLT32, "drop_in_place", VOTES_DROP, ROLE),
        (0xE1, PLT32, "drop_in_place", VOTES_DROP, ROLE),
        (0x127, GOTPCREL, "memmove", MEMMOVE, "memmove of the tail on unwind"),
        (0x136, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
)

base.SOURCE_CONTROLS = [
    ("dedup_by_vote_key_row96", "    pub qty: u64,", "    pub qty: u32,"),
    ("dedup_by_vote_key_row96", "            if a.0 == b.0 {", "            if a.0 == b.0 && std::hint::black_box(true) {"),
    ("dedup_by_vote_unit_row64", "pub fn collect_unit(m: BTreeMap<(), Votes>) -> L1Map<(), Votes> {", "pub fn collect_unit(m: BTreeMap<u8, Votes>) -> L1Map<u8, Votes> {"),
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
