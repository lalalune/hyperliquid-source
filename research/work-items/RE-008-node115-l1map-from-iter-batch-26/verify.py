#!/usr/bin/env python3
"""Rebuild probe.rs and compare three complete #115 L1Map::from_iter functions.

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
    0x64DF4A0: 0x635DE30,  # _rjem_sdallocx
    0x64DF4C0: 0x1680CAB,  # core::panicking::panic_in_cleanup
    0x64E92E0: 0x36F5370,  # driftsort_main (btree_u32_flag)
    0x64E9258: 0x36F1BD0,  # driftsort_main (btree_unit_64)
    0x64E9430: 0x36FEC50,  # driftsort_main (range_deque_40)
}

# Trigger wrapper -> logical function name (each wrapper calls its unique from_iter).
TRIGGERS = {
    "trigger_btree_u32_flag": "l1map_from_iter_btree_u32_flag",
    "trigger_btree_unit_64": "l1map_from_iter_btree_unit_64",
    "trigger_range_deque_40": "l1map_from_iter_range_deque_40",
}

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = {
    "l1map_from_iter_btree_u32_flag": (0x3BCB350, 0x3BCB547, [
        (0x64, PLT32, "Vec", 0x3DAC4E0, "Vec::from_iter collect"),
        (0xA7, PLT32, "shrink_to", 0x456A990, "VecDeque::shrink_to"),
        (0xE4, PLT32, "smallsort", 0x4373DB0, "insertion_sort_shift_left"),
        (0x18B, PLT32, "BTreeMap", 0x387E260, "BTreeMap::from_iter"),
        (0x1B6, GOTPCREL, "driftsort_main", 0x64E92E0, "driftsort_main"),
        (0x1EB, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x1F3, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "l1map_from_iter_btree_unit_64": (0x3BCBB10, 0x3BCBC78, [
        (0x60, PLT32, "Vec", 0x3DD56C0, "Vec::from_iter collect"),
        (0x88, PLT32, "dedup_by", 0x3D9AF80, "Vec::dedup_by"),
        (0xC6, PLT32, "BTreeMap", 0x387EFF0, "BTreeMap::from_iter"),
        (0x100, PLT32, "shrink_to", 0x4567F60, "VecDeque::shrink_to"),
        (0x12F, GOTPCREL, "driftsort_main", 0x64E9258, "driftsort_main"),
        (0x141, PLT32, "", 0x3D02C30, "drop_in_place IntoIter/Vec (local section sym)"),
        (0x149, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
        (0x156, PLT32, "", 0x3D006A0, "drop_in_place Vec (local section sym)"),
        (0x15E, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x164, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
    "l1map_from_iter_range_deque_40": (0x3BCC710, 0x3BCC837, [
        (0xE, PLT32, "Vec", 0x3DAFB40, "Vec::from_iter collect (Map<Range<u64>, F>)"),
        (0x36, PLT32, "dedup_by", 0x3D9A700, "Vec::dedup_by"),
        (0x75, PLT32, "BTreeMap", 0x3882F90, "BTreeMap::from_iter"),
        (0xAF, PLT32, "shrink_to", 0x4568D20, "VecDeque::shrink_to"),
        (0xDE, PLT32, "smallsort", 0x43734F0, "insertion_sort_shift_left"),
        (0xEE, GOTPCREL, "driftsort_main", 0x64E9430, "driftsort_main"),
        (0x100, PLT32, "", 0x3CFDC40, "drop_in_place VecDeque (local section sym)"),
        (0x108, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
        (0x115, PLT32, "", 0x3CF9DE0, "drop_in_place Vec (local section sym)"),
        (0x11D, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x123, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
}

base.SOURCE_CONTROLS = [
    ("l1map_from_iter_btree_u32_flag", "if vec.len() > 64 {", "if vec.len() > 32 {"),
    ("l1map_from_iter_btree_u32_flag", "pub fn trigger_btree_u32_flag(m: BTreeMap<u32, bool>) -> L1Map<u32, bool>", "pub fn trigger_btree_u32_flag(m: BTreeMap<u64, bool>) -> L1Map<u64, bool>"),
    ("l1map_from_iter_btree_unit_64", "pub struct Drop64([u64; 8]);", "pub struct Drop64([u64; 9]);"),
    ("l1map_from_iter_btree_unit_64", "pub fn trigger_btree_unit_64(m: BTreeMap<(), Drop64>) -> L1Map<(), Drop64>", "pub fn trigger_btree_unit_64(m: BTreeMap<u8, Drop64>) -> L1Map<u8, Drop64>"),
    ("l1map_from_iter_range_deque_40", "d.shrink_to_fit();", ""),
    ("l1map_from_iter_range_deque_40", "L1Map<u64, VecDeque<Drop16>>", "L1Map<u64, VecDeque<u64>>"),
]

def build(source):
    """Build rlib with PIC and resolve each unique L1Map::from_iter via its trigger call."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source, encoding="utf-8")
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
