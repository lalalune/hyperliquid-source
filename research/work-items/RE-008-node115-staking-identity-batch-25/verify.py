#!/usr/bin/env python3
"""Rebuild probe.rs and compare nine complete #115 L1Map::from_iter functions.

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
    0x64E8018: 0x36F90E0,  # driftsort_main (drop200_72a)
    0x64E8060: 0x36F5930,  # driftsort_main (drop200_72b)
    0x64E90C8: 0x36E8590,  # driftsort_main (addr_u64_64)
    0x64E90E8: 0x36E96B0,  # driftsort_main (btree_u64)
    0x64E9108: 0x36EA4F0,  # driftsort_main (vec_u64_24)
    0x64E91A0: 0x36ED870,  # driftsort_main (k32_u64_72)
    0x64E92C8: 0x36F4E20,  # driftsort_main (addr_u64_80a)
    0x64E92D8: 0x36F5260,  # driftsort_main (addr_u64_80b)
    0x64E93E0: 0x36FCE70,  # driftsort_main (k32_u64_120)
}

# Trigger wrapper -> logical function name (each wrapper tail/direct-calls its unique from_iter).
TRIGGERS = {
    "trigger_k32_u64_72": "l1map_from_iter_k32_u64_72",
    "trigger_k32_u64_120": "l1map_from_iter_k32_u64_120",
    "trigger_addr_u64_80a": "l1map_from_iter_addr_u64_80a",
    "trigger_btree_u64": "l1map_from_iter_btree_u64",
    "trigger_vec_u64_24": "l1map_from_iter_vec_u64_24",
    "trigger_drop200_72a": "l1map_from_iter_drop200_72a",
    "trigger_drop200_72b": "l1map_from_iter_drop200_72b",
    "trigger_addr_u64_80b": "l1map_from_iter_addr_u64_80b",
    "trigger_addr_u64_64": "l1map_from_iter_addr_u64_64",
}

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = {
    "l1map_from_iter_k32_u64_72": (0x3BCB550, 0x3BCB6B7, [
        (0x41, PLT32, "Vec", 0x3DD9480, "Vec::from_iter collect"),
        (0x69, PLT32, "dedup_by", 0x3D9B3F0, "Vec::dedup_by"),
        (0xA8, PLT32, "BTreeMap", 0x38875A0, "BTreeMap::from_iter"),
        (0xDB, PLT32, "shrink_to", 0x4566A90, "VecDeque::shrink_to"),
        (0x10F, PLT32, "smallsort", 0x4371B90, "insertion_sort_shift_left"),
        (0x122, GOTPCREL, "driftsort_main", 0x64E91A0, "driftsort_main"),
        (0x15B, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x163, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "l1map_from_iter_k32_u64_120": (0x3BCB810, 0x3BCB99E, [
        (0x65, PLT32, "Vec", 0x3DCE3C0, "Vec::from_iter collect"),
        (0x8D, PLT32, "dedup_by", 0x3D99E80, "Vec::dedup_by"),
        (0xCC, PLT32, "BTreeMap", 0x3885000, "BTreeMap::from_iter"),
        (0xFF, PLT32, "shrink_to", 0x4568770, "VecDeque::shrink_to"),
        (0x136, PLT32, "smallsort", 0x4370660, "insertion_sort_shift_left"),
        (0x149, GOTPCREL, "driftsort_main", 0x64E93E0, "driftsort_main"),
        (0x182, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x18A, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "l1map_from_iter_addr_u64_80a": (0x3BCB9A0, 0x3BCBB02, [
        (0x41, PLT32, "Vec", 0x3DBFFF0, "Vec::from_iter collect"),
        (0x69, PLT32, "dedup_by", 0x3D99000, "Vec::dedup_by"),
        (0xA7, PLT32, "BTreeMap", 0x388DE40, "BTreeMap::from_iter"),
        (0xDA, PLT32, "shrink_to", 0x4563680, "VecDeque::shrink_to"),
        (0x10E, PLT32, "smallsort", 0x436CA80, "insertion_sort_shift_left"),
        (0x121, GOTPCREL, "driftsort_main", 0x64E92C8, "driftsort_main"),
        (0x156, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x15E, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "l1map_from_iter_btree_u64": (0x3BCBDE0, 0x3BCBF63, [
        (0x62, PLT32, "Vec", 0x3DAA3A0, "Vec::from_iter collect"),
        (0x8A, PLT32, "dedup_by", 0x3D99000, "Vec::dedup_by"),
        (0xC8, PLT32, "BTreeMap", 0x388E970, "BTreeMap::from_iter"),
        (0xFB, PLT32, "shrink_to", 0x4563680, "VecDeque::shrink_to"),
        (0x12F, PLT32, "smallsort", 0x436CA80, "insertion_sort_shift_left"),
        (0x142, GOTPCREL, "driftsort_main", 0x64E90E8, "driftsort_main"),
        (0x177, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x17F, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "l1map_from_iter_vec_u64_24": (0x3BCBF70, 0x3BCC17A, [
        (0x3E, PLT32, "Vec", 0x3D7DFB0, "Vec::from_iter collect"),
        (0x81, PLT32, "shrink_to", 0x45630D0, "VecDeque::shrink_to"),
        (0xBE, PLT32, "smallsort", 0x4372930, "insertion_sort_shift_left"),
        (0x19A, PLT32, "BTreeMap", 0x387F9E0, "BTreeMap::from_iter"),
        (0x1C5, GOTPCREL, "driftsort_main", 0x64E9108, "driftsort_main"),
        (0x1FE, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x206, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "l1map_from_iter_drop200_72a": (0x3BCC180, 0x3BCC2DA, [
        (0x3F, PLT32, "Vec", 0x3DBEDF0, "Vec::from_iter collect"),
        (0x67, PLT32, "dedup_by", 0x3D9A220, "Vec::dedup_by"),
        (0xA8, PLT32, "BTreeMap", 0x388FCE0, "BTreeMap::from_iter"),
        (0xE2, PLT32, "shrink_to", 0x4564E80, "VecDeque::shrink_to"),
        (0x111, PLT32, "smallsort", 0x436E3C0, "insertion_sort_shift_left"),
        (0x121, GOTPCREL, "driftsort_main", 0x64E8018, "driftsort_main"),
        (0x133, PLT32, "", 0x3CFA100, "drop_in_place VecDeque (local section sym)"),
        (0x13B, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
        (0x148, PLT32, "", 0x3CF4270, "drop_in_place Vec (local section sym)"),
        (0x150, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x156, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
    "l1map_from_iter_drop200_72b": (0x3BCC2E0, 0x3BCC43A, [
        (0x3F, PLT32, "Vec", 0x3DB33F0, "Vec::from_iter collect"),
        (0x67, PLT32, "dedup_by", 0x3D9A220, "Vec::dedup_by"),
        (0xA8, PLT32, "BTreeMap", 0x3894400, "BTreeMap::from_iter"),
        (0xE2, PLT32, "shrink_to", 0x4564E80, "VecDeque::shrink_to"),
        (0x111, PLT32, "smallsort", 0x436E3C0, "insertion_sort_shift_left"),
        (0x121, GOTPCREL, "driftsort_main", 0x64E8060, "driftsort_main"),
        (0x133, PLT32, "", 0x3CFA0A0, "drop_in_place VecDeque (local section sym)"),
        (0x13B, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
        (0x148, PLT32, "", 0x3CF4210, "drop_in_place Vec (local section sym)"),
        (0x150, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x156, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
    "l1map_from_iter_addr_u64_80b": (0x3BCC440, 0x3BCC5A2, [
        (0x41, PLT32, "Vec", 0x3DDA220, "Vec::from_iter collect"),
        (0x69, PLT32, "dedup_by", 0x3D99730, "Vec::dedup_by"),
        (0xA7, PLT32, "BTreeMap", 0x3883480, "BTreeMap::from_iter"),
        (0xDA, PLT32, "shrink_to", 0x4563A70, "VecDeque::shrink_to"),
        (0x10E, PLT32, "smallsort", 0x436E0A0, "insertion_sort_shift_left"),
        (0x121, GOTPCREL, "driftsort_main", 0x64E92D8, "driftsort_main"),
        (0x156, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x15E, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
    "l1map_from_iter_addr_u64_64": (0x3BCC5B0, 0x3BCC709, [
        (0x38, PLT32, "Vec", 0x3D5D540, "Vec::from_iter collect"),
        (0x60, PLT32, "dedup_by", 0x3D99000, "Vec::dedup_by"),
        (0x9E, PLT32, "BTreeMap", 0x38969F0, "BTreeMap::from_iter"),
        (0xD1, PLT32, "shrink_to", 0x4563680, "VecDeque::shrink_to"),
        (0x105, PLT32, "smallsort", 0x436CA80, "insertion_sort_shift_left"),
        (0x118, GOTPCREL, "driftsort_main", 0x64E90C8, "driftsort_main"),
        (0x14D, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x155, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
    ]),
}

base.SOURCE_CONTROLS = [
    ("l1map_from_iter_k32_u64_72", "if vec.len() > 64 {", "if vec.len() > 32 {"),
    ("l1map_from_iter_k32_u64_120", "def_iter!(Iter120, 15);", "def_iter!(Iter120, 16);"),
    ("l1map_from_iter_addr_u64_80a", "d.shrink_to_fit();", ""),
    ("l1map_from_iter_btree_u64", "std::mem::swap(a, b);", ""),
    ("l1map_from_iter_vec_u64_24", "pub fn trigger_vec_u64_24(v: Vec<(u64, [u64; 2])>) -> L1Map<u64, [u64; 2]>", "pub fn trigger_vec_u64_24(v: Vec<(u64, [u64; 3])>) -> L1Map<u64, [u64; 3]>"),
    ("l1map_from_iter_drop200_72a", "pub struct DropRowA([u64; 25]);", "pub struct DropRowA([u64; 26]);"),
    ("l1map_from_iter_drop200_72b", "pub struct DropRowB([u64; 25]);", "pub struct DropRowB([u64; 26]);"),
    ("l1map_from_iter_addr_u64_80b", "def_iter!(Iter80B, 10);", "def_iter!(Iter80B, 11);"),
    ("l1map_from_iter_addr_u64_64", "def_iter!(Iter64, 8);", "def_iter!(Iter64, 9);"),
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
