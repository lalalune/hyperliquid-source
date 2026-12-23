#!/usr/bin/env python3
"""Rebuild probe.rs and compare four complete #115 L1Map::from_iter functions (Vec::new + extend form).

Uses the batch-1 rlib verifier with `-Crelocation-model=pic` (matching #115's
GOTPCREL driftsort_main call sites), deterministic double-build, GOT RELATIVE
slot verification, and byte/destination/source negative controls.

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

# R_X86_64_RELATIVE GOT slots in #115 and their resolved target VAs.
SLOTS = {
    0x64DF4A0: 0x635DE30,  #  _rjem_sdallocx
    0x64DF4C0: 0x1680CAB,  #  core::panicking::panic_in_cleanup
    0x64E9170: 0x36EC7A0,  #  driftsort_main (addr_pair)
    0x64E93E8: 0x36FD080,  #  driftsort_main (u64_drop32)
    0x64E9030: 0x36E5210,  #  driftsort_main (addr_set)
    0x64E91F8: 0x36EFF20,  #  driftsort_main (u64_vec_row)
}

TRIGGERS = {
    "trigger_a": "from_iter_addr_pair",
    "trigger_b": "from_iter_u64_drop32",
    "trigger_c": "from_iter_addr_set",
    "trigger_d": "from_iter_u64_vec_row",
}

EXT = "spec_extend"
base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = {
    "from_iter_addr_pair": (0x3C6D480, 0x3C6D61C, [
        (0x4A, PLT32, EXT, 0x3D9DDA0, "Vec::spec_extend"),
        (0x81, PLT32, "dedup_by", 0x3D9B280, "Vec::dedup_by"),
        (0xC6, PLT32, "BTreeMap", 0x3881C40, "BTreeMap::from_iter"),
        (0xF9, PLT32, "shrink_to", 0x4563BC0, "VecDeque::shrink_to"),
        (0x12D, PLT32, "smallsort", 0x436D780, "insertion_sort_shift_left"),
        (0x140, GOTPCREL, "driftsort_main", 0x64E9170, "driftsort_main"),
        (0x190, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x198, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "from_iter_u64_drop32": (0x3C6D620, 0x3C6D7A5, [
        (0x48, PLT32, EXT, 0x3D9C4B0, "Vec::spec_extend"),
        (0x7F, PLT32, "dedup_by", 0x3D98E30, "Vec::dedup_by"),
        (0xBE, PLT32, "BTreeMap", 0x38842B0, "BTreeMap::from_iter"),
        (0xF8, PLT32, "shrink_to", 0x456A3B0, "VecDeque::shrink_to"),
        (0x127, PLT32, "smallsort", 0x4373A00, "insertion_sort_shift_left"),
        (0x137, GOTPCREL, "driftsort_main", 0x64E93E8, "driftsort_main"),
        (0x149, PLT32, "", 0x3D02F50, "drop_in_place VecDeque (local section sym)"),
        (0x151, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
        (0x15E, PLT32, "", 0x3D00950, "drop_in_place Vec (local section sym)"),
        (0x166, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
        (0x173, PLT32, "drop_in_place", 0x4530940, "drop_in_place Vec, copy from the extend helper's unit"),
        (0x17B, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x181, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
    "from_iter_addr_set": (0x3C6D7B0, 0x3C6D93A, [
        (0x41, PLT32, EXT, 0x3D9E390, "Vec::spec_extend"),
        (0x78, PLT32, "dedup_by", 0x3D99FF0, "Vec::dedup_by"),
        (0xB7, PLT32, "BTreeMap", 0x387B1E0, "BTreeMap::from_iter"),
        (0xEA, PLT32, "shrink_to", 0x4564BA0, "VecDeque::shrink_to"),
        (0x11E, PLT32, "smallsort", 0x436C070, "insertion_sort_shift_left"),
        (0x131, GOTPCREL, "driftsort_main", 0x64E9030, "driftsort_main"),
        (0x17E, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x186, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "from_iter_u64_vec_row": (0x3C6D940, 0x3C6DABB, [
        (0x3F, PLT32, EXT, 0x3D9CB20, "Vec::spec_extend"),
        (0x76, PLT32, "dedup_by", 0x3D992B0, "Vec::dedup_by"),
        (0xB4, PLT32, "BTreeMap", 0x387B6D0, "BTreeMap::from_iter"),
        (0xEE, PLT32, "shrink_to", 0x4566C00, "VecDeque::shrink_to"),
        (0x11D, PLT32, "smallsort", 0x436FBD0, "insertion_sort_shift_left"),
        (0x12D, GOTPCREL, "driftsort_main", 0x64E91F8, "driftsort_main"),
        (0x13F, PLT32, "", 0x3D07D10, "drop_in_place VecDeque (local section sym)"),
        (0x147, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x154, PLT32, "", 0x3D06720, "drop_in_place Vec (local section sym)"),
        (0x15C, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x169, PLT32, "drop_in_place", 0x4533700, "drop_in_place Vec, copy from the extend helper's unit"),
        (0x171, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x177, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
}

base.SOURCE_CONTROLS = [
    ("from_iter_addr_pair", "let mut vec: Vec<(K, V)> = vecs::collect_extend(iter);", "let mut vec: Vec<(K, V)> = iter.into_iter().collect();"),
    ("from_iter_addr_pair", "if vec.len() > 64 {", "if vec.len() > 32 {"),
    ("from_iter_addr_set", "pub fn trigger_c(s: SrcH<(Address, ()), 3>) -> L1Map<Address, ()>", "pub fn trigger_c(s: SrcH<(Address, ()), 4>) -> L1Map<Address, ()>"),
    ("from_iter_u64_drop32", "pub fn trigger_b(s: Src<(u64, DropN<4>), 5>) -> L1Map<u64, DropN<4>>", "pub fn trigger_b(s: Src<(u64, (Vec<u64>, u64)), 5>) -> L1Map<u64, (Vec<u64>, u64)>"),
    ("from_iter_u64_vec_row", "pub fn trigger_d(s: Src<(u64, (Vec<[u64; 9]>, [u64; 9])), 3>) -> L1Map<u64, (Vec<[u64; 9]>, [u64; 9])>", "pub fn trigger_d(s: Src<(u64, DropN<12>), 3>) -> L1Map<u64, DropN<12>>"),
]

def build(source):
    """Build rlib with PIC and resolve each unique L1Map::from_iter via its trigger call."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source)
        subprocess.run(
            ["rustc", "+1.95.0", *FLAGS, "probe.rs", "-o", "libp.rlib"],
            cwd=folder, check=True, capture_output=True, text=True,
        )
        objects = [base.Object(m) for m in base.members((folder / "libp.rlib").read_bytes())]

    # Map symbol -> (bytes, relocs) across all CGU objects.
    all_funcs = {}
    for obj in objects:
        for sym in obj.symbols:
            sname = sym[0] if isinstance(sym, tuple) else sym
            if sname in TRIGGERS or ("from_iter" in sname and "L1Map" in sname):
                res = obj.function(sname)
                if res is not None:
                    all_funcs[sname] = res

    found = {}
    for trig, logical in TRIGGERS.items():
        require(trig in all_funcs, f"missing trigger {trig}")
        _, trels = all_funcs[trig]
        callees = [s for _, _, _, s in trels if "from_iter" in s and "L1Map" in s]
        require(len(callees) == 1, f"{trig}: expected 1 from_iter callee, got {callees}")
        callee = callees[0]
        require(callee in all_funcs, f"missing callee {callee}")
        found[logical] = all_funcs[callee]
    require(len(set(id(v) for v in found.values())) == len(TRIGGERS), "duplicate from_iter symbol")
    return found


def check_slots(node):
    """Verify every R_X86_64_RELATIVE GOT slot in #115."""
    # Parse .rela.dyn from #115 ELF directly
    from elftools.elf.elffile import ELFFile
    with open(base.NODE, "rb") as f:
        elf = ELFFile(f)
        relas = {
            r["r_offset"]: r["r_addend"]
            for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8
        }
    for slot, target in SLOTS.items():
        require(relas.get(slot) == target, f"GOT slot {slot:#x}: got {relas.get(slot)}, want {target:#x}")


base.build = build

if __name__ == "__main__":
    _node = base.Node()
    check_slots(_node)
    base.main()
