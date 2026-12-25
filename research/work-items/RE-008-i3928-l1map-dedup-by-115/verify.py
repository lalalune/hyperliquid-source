#!/usr/bin/env python3
"""Rebuild probe.rs and compare four complete #115 Vec::dedup_by bodies called by L1Map::from_iter.

The callers are the L1Map::from_iter windows of RE-008-i3928-l1map-extend-from-iter-115
(0x3c6d620, 0x3c6d480, 0x3c6d7b0, 0x3c6d940). probe.rs is that packet probe with two changes: the
40-byte row of 0x3c6d620 is (K2, BTreeSet<Address>) with a 16-byte key K2(u64, bool) instead of
the (u64, DropN<4>) stand-in, and the 104-byte row of 0x3c6d940 is (Address, (Vec<[u64; 9]>,
[u64; 7])) instead of (u64, (Vec<[u64; 9]>, [u64; 9])). dedup_by compares the u64 and the byte and drops the 24-byte value
through 0x392ffe0, a BTreeMap<[u8; 20], SetValZST> drop. The from_iter bodies are not
registered again here.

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

MEMMOVE = 0x64DF568

SLOTS = dict([
    (SDALLOCX, 0x635DE30),
])

TRIGGERS = dict(
    trigger_b="dedup_by_k16_btreeset",
    trigger_a="dedup_by_addr_pair",
    trigger_c="dedup_by_addr_set",
    trigger_d="dedup_by_addr_vec72",
)

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = dict(
    dedup_by_k16_btreeset=(0x3D98E30, 0x3D98FF5, [
        (0xA9, PLT32, "BTreeMap", 0x392FFE0, "drop of the BTreeSet<Address> value (RE-002 rust-core window)"),
        (0x15A, PLT32, "BTreeMap", 0x392FFE0, "drop of the BTreeSet<Address> value (RE-002 rust-core window)"),
        (0x1AE, GOTPCREL, "memmove", MEMMOVE, "memmove of the tail on unwind"),
        (0x1C1, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    dedup_by_addr_pair=(0x3D9B280, 0x3D9B3E5, []),
    dedup_by_addr_set=(0x3D99FF0, 0x3D9A112, []),
    dedup_by_addr_vec72=(0x3D992B0, 0x3D995B6, [
        (0x152, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x166, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
    ]),
)

base.SOURCE_CONTROLS = [
    ("dedup_by_k16_btreeset", "pub struct K2(pub u64, pub bool);", "pub struct K2(pub u64, pub u32);"),
    ("dedup_by_k16_btreeset", "            if a.0 == b.0 {", "            if a.0 == b.0 && black_box(true) {"),
    ("dedup_by_addr_vec72", "Src<(Address, (Vec<[u64; 9]>, [u64; 7])), 3>) -> L1Map<Address, (Vec<[u64; 9]>, [u64; 7])>", "Src<(u64, (Vec<[u64; 9]>, [u64; 9])), 3>) -> L1Map<u64, (Vec<[u64; 9]>, [u64; 9])>"),
    ("dedup_by_addr_set", "pub fn trigger_c(s: SrcH<(Address, ()), 3>) -> L1Map<Address, ()>", "pub fn trigger_c(s: SrcH<(Address, u8), 3>) -> L1Map<Address, u8>"),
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
