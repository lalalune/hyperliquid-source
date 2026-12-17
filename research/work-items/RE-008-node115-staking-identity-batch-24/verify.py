#!/usr/bin/env python3
"""Rebuild probe.rs and compare six complete #115 staking functions.

Uses the verifiers of batches 1 to 10, with the ThinLTO build of batch 6 and
the constant/slot/location checks of batches 4, 10, and 22.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_10", HERE.parent / "RE-008-node115-staking-identity-batch-10/verify.py")
batch_10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_10)
batch_4, base = batch_10.batch_4, batch_10.base
batch_2 = batch_4.batch_3.batch_2
require = base.require

# Support 0-relocation functions (no SHT_RELA section emitted for them).
_orig_named = batch_2.named
batch_2.named = lambda obj, name, rels: [] if not rels else _orig_named(obj, name, rels)

PC32, PLT32, GOTPCREL = batch_10.PC32, base.PLT32, base.GOTPCREL
MEMCMP = batch_4.MEMCMP
batch_4.OPCODES[PC32] = [b"\x8b\x05", b"\x48\x8d\x05", b"\x48\x8d\x3d", b"\x48\x8d\x0d", b"\x4c\x8d\x05"]
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15", b"\xff\x25", b"\x4c\x8b\x25", b"\x4c\x8b\x2d"]

# Source location, RELATIVE pointer slots, and LazyLock Once-state addends.
LOCATIONS = {0x64936A8: (b"/library/std/src/sync/once.rs", 219, 20)}
SLOTS = {
    0x64E5BE8: 0x46F3FC0,  # foundation_validators
    0x64DF9F0: 0x5C87D50,  # std::sys::sync::once::futex::Once::call
}
ADDENDS = {("exempt_set", 0x8): 0x14, ("exempt_set", 0x3F): 0x14}

# Logical function name -> unique symbol matcher in built object files.
SYMBOL_MATCHERS = {
    "balance": lambda s: s == "balance",
    "exempt_set": lambda s: s == "exempt_set",
    "partition_point_moment": lambda s: s == "partition_point_moment",
    "dedup_address_pairs": lambda s: "8dedup_by" in s,
    "checked_sum_stakes": lambda s: "23checked_sum_stakes_impl" in s,
    "checked_sum_epoch_stakes": lambda s: "22checked_sum_epoch_impl" in s,
}

base.HERE = HERE
base.FUNCTIONS = {
    "balance": (0x3C3B8E0, 0x3C3BBC9, [
        (0x57, GOTPCREL, "memcmp", MEMCMP, "memcmp, balances B-tree lookup"),
        (0x121, PLT32, "search", 0x4556850, "ring binary search for balances (contract)"),
        (0x1B8, GOTPCREL, "memcmp", MEMCMP, "memcmp, pending B-tree lookup"),
        (0x291, PLT32, "search", 0x4557AD0, "ring binary search for pending (contract)"),
    ]),
    "exempt_set": (0x46F40B0, 0x46F411D, [
        (0x8, PC32, "EXEMPT_MAINNET", 0x64FDBA8, "LazyLock Once state for mainnet exempt set"),
        (0x13, PC32, "EXEMPT_MAINNET", 0x64FDB90, "LazyLock value for mainnet exempt set"),
        (0x1E, GOTPCREL, "foundation_validators", 0x64E5BE8, "tail call foundation_validators(chain)"),
        (0x29, PC32, "EXEMPT_MAINNET", 0x64FDB90, "LazyLock value for mainnet exempt set"),
        (0x3F, PC32, "EXEMPT_MAINNET", 0x64FDBA8, "LazyLock Once state for mainnet exempt set"),
        (0x46, PC32, "Lanon", 0x6493680, "first-use closure vtable"),
        (0x4D, PC32, "Lanon", 0x64936A8, "first-use caller location"),
        (0x5D, GOTPCREL, "Once4call", 0x64DF9F0, "std Once::call"),
        (0x68, PC32, "EXEMPT_MAINNET", 0x64FDB90, "LazyLock value for mainnet exempt set"),
    ]),
    "partition_point_moment": (0x3D5C5D0, 0x3D5C67A, []),
    "dedup_address_pairs": (0x3D99000, 0x3D99138, []),
    "checked_sum_stakes": (0x434F110, 0x434F28C, [
        (0xE4, PLT32, "tree_step", 0x37C2EF0, "BTreeMap iterator step (contract)"),
    ]),
    "checked_sum_epoch_stakes": (0x434F290, 0x434F40A, [
        (0xE4, PLT32, "tree_step", 0x37C3960, "BTreeMap iterator step (contract)"),
    ]),
}
batch_10.CONSTANTS.clear()

# Source edits that must stop the named function from matching.
base.SOURCE_CONTROLS = [
    ("balance", "total.saturating_sub(pending.wei)", "total.wrapping_sub(pending.wei)"),
    ("balance", "head: [u8; 0x228],", "head: [u8; 0x230],"),
    ("balance", "gap: [u8; 0x20],", "gap: [u8; 0x28],"),
    ("exempt_set", "if chain == Chain::Mainnet {", "if chain == Chain::Testnet {"),
    ("partition_point_moment", "slice.partition_point(|e| e.moment < *key)", "slice.partition_point(|e| e.moment <= *key)"),
    ("partition_point_moment", "rest: [u32; 7],", "rest: [u32; 8],"),
    ("dedup_address_pairs", "std::mem::swap(a, b);", ""),
    ("dedup_address_pairs", "val: u64,", "val: [u64; 2],"),
    ("checked_sum_stakes", "m.values().map(|v| v.b)", "m.values().map(|v| v.a)"),
    ("checked_sum_epoch_stakes", "if epoch == row.epoch { row.min_wei } else { row.wei }",
     "if epoch == row.epoch { row.wei } else { row.min_wei }"),
    ("checked_sum_epoch_stakes", "if epoch == row.epoch", "if row.epoch == epoch"),
]

_orig_build = base.build
_check_bindings, _evaluate = base.check_bindings, base.evaluate


def build(source):
    """Build probe.rs and extract both exported and monomorphized target symbols."""
    import subprocess, tempfile
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        (folder / "probe.rs").write_text(source)
        subprocess.run(
            ["rustc", "+1.95.0", *base.FLAGS, "probe.rs", "-o", "lib.so"],
            cwd=folder, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        found = {}
        for obj_path in sorted(folder.glob("*.rcgu.o")):
            obj = base.Object(obj_path.read_bytes())
            for sym in obj.symbols:
                sname = sym[0] if isinstance(sym, tuple) else sym
                for logical, pred in SYMBOL_MATCHERS.items():
                    if logical not in found and pred(sname):
                        res = obj.function(sname)
                        if res is not None:
                            found[logical] = (res[0], res[1], {})
        require(set(found) == set(base.FUNCTIONS), f"missing symbols: {set(base.FUNCTIONS) - set(found)}")
        return found


def check_bindings(name, target, relocations):
    _check_bindings(name, target, [(at, kind, -4, symbol) for at, kind, _, symbol in relocations])


def evaluate(node, found):
    for name, (_, relocations, _) in found.items():
        for at, _, addend, _ in relocations:
            require(addend == ADDENDS.get((name, at), -4), f"{name} addend {at:#x} got {addend}")
    return _evaluate(node, found)


base.build = batch_10.build = build
base.check_bindings = check_bindings
base.evaluate = evaluate


def check_data(node):
    for at, (path, *place) in LOCATIONS.items():
        length, *found = struct.unpack("<QII", node.read(at + 8, 16))
        require(found == place, f"location {at:#x}")
        require(node.read(node.relative(at), length).endswith(path), f"location file {at:#x}")
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()
