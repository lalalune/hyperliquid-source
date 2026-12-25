#!/usr/bin/env python3
"""Rebuild probe.rs and compare #115 L1Map::from_iter 0x3c6dac0 and its Vec::dedup_by 0x3d99c40.

The 64-byte row is (Address, (Option<Vec<[u64; 2]>>, [u64; 2])): dedup_by compares the 20-byte
key and frees the 16-byte-element buffer of the dropped value when its capacity is neither 0 nor
the None niche. probe.rs is the probe of RE-008-i3928-l1map-dedup-by-115 plus trigger_e.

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
    (PANIC_CLEANUP, 0x1680CAB),
    (0x64E9070, 0x36E66C0),
])

TRIGGERS = dict(
    trigger_e="from_iter_addr_option_vec",
)

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = dict(
    from_iter_addr_option_vec=(0x3C6DAC0, 0x3C6DC3B, [
        (0x3F, PLT32, "spec_extend", 0x3D9C7D0, "Vec::spec_extend"),
        (0x76, PLT32, "dedup_by", 0x3D99C40, "Vec::dedup_by (this packet)"),
        (0xB4, PLT32, "BTreeMap", 0x3883CA0, "BTreeMap::from_iter"),
        (0xEE, PLT32, "shrink_to", 0x4566680, "VecDeque::shrink_to"),
        (0x11D, PLT32, "insertion_sort_shift_left", 0x4376140, "insertion_sort_shift_left"),
        (0x12D, GOTPCREL, "driftsort_main", 0x64E9070, "driftsort_main"),
        (0x13F, PLT32, "", 0x3D02890, "drop_in_place VecDeque (local section sym)"),
        (0x147, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
        (0x154, PLT32, "", 0x3D00480, "drop_in_place Vec (local section sym)"),
        (0x15C, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x169, PLT32, "drop_in_place", 0x4530780, "drop_in_place Vec, copy from the extend helper unit"),
        (0x171, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x177, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
    dedup_by_addr_option_vec=(0x3D99C40, 0x3D99E7C, [
        (0x115, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x136, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
    ]),
)

base.SOURCE_CONTROLS = [
    ("dedup_by_addr_option_vec", "pub fn trigger_e(s: Src<(Address, (Option<Vec<[u64; 2]>>, [u64; 2])), 3>) -> L1Map<Address, (Option<Vec<[u64; 2]>>, [u64; 2])>", "pub fn trigger_e(s: Src<(Address, (Vec<[u64; 2]>, [u64; 2])), 3>) -> L1Map<Address, (Vec<[u64; 2]>, [u64; 2])>"),
    ("from_iter_addr_option_vec", "pub fn trigger_e(s: Src<(Address, (Option<Vec<[u64; 2]>>, [u64; 2])), 3>) -> L1Map<Address, (Option<Vec<[u64; 2]>>, [u64; 2])>", "pub fn trigger_e(s: Src<(u64, (Option<Vec<[u64; 2]>>, [u64; 2])), 3>) -> L1Map<u64, (Option<Vec<[u64; 2]>>, [u64; 2])>"),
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
    """Build the rlib and resolve trigger_e -> L1Map::from_iter -> Vec::dedup_by."""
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
    require("trigger_e" in funcs, "missing trigger_e")
    fi = [s for _, _, _, s in funcs["trigger_e"][1] if "L1Map" in s and "from_iter" in s]
    require(len(fi) == 1 and fi[0] in funcs, f"from_iter callee {fi}")
    dd = [s for _, _, _, s in funcs[fi[0]][1] if "dedup_by" in s]
    require(len(dd) == 1 and dd[0] in funcs, f"dedup_by callee {dd}")
    return dict(from_iter_addr_option_vec=funcs[fi[0]], dedup_by_addr_option_vec=funcs[dd[0]])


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
