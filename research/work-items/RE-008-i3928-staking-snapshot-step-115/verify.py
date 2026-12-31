#!/usr/bin/env python3
"""Rebuild ty.rs and probe.rs and compare the #115 staking snapshot step 0x36cab90.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json

PLAN rows: offset, kind, addend, symbol or section fragment, #115 destination, role.
SLOTS rows: GOT or data slot, its R_X86_64_RELATIVE addend, what it holds.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_1", ROOT / "research/work-items/RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
compare, digest, require = base.compare, base.digest, base.require

FLAGS = ["--edition=2024", "--crate-type=rlib", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=16", "-Crelocation-model=pie"]
NAME, START, END = "maybe_snapshot", 0x36CAB90, 0x36CB1AC
PC32, PLT32, GOTPCREL = 2, 4, 9
PLAN = [
    (0x1E4, PLT32, -4, "clone_subtree", 0x39221A0, "BTreeMap clone_subtree"),
    (0x1F7, PLT32, -4, "VecDeque", 0x457FDC0, "VecDeque clone"),
    (0x282, PLT32, -4, "6insert", 0x3CDAD90, "L1Map insert (contract)"),
    (0x2DF, PLT32, -4, "BTreeMap", 0x3934C80, "BTreeMap drop"),
    (0x310, PLT32, -4, "drop_in_place", 0x452BDE0, "row slice drop"),
    (0x31D, PLT32, -4, "drop_in_place", 0x452BDE0, "row slice drop"),
    (0x331, GOTPCREL, -4, "_rjem_sdallocx", 0x64DF4A0, "sdallocx GOT slot"),
    (0x368, PC32, 20, "ARGUMENTS", 0x64F01D8, "LazyLock once state"),
    (0x396, PLT32, -4, "BTreeMap", 0x3934C80, "BTreeMap drop"),
    (0x4C6, PLT32, -4, "pop_first", 0x3CEB2F0, "L1Map pop_first (contract)"),
    (0x534, PLT32, -4, "drop_in_place", 0x452BDE0, "row slice drop"),
    (0x53F, PLT32, -4, "drop_in_place", 0x452BDE0, "row slice drop"),
    (0x557, GOTPCREL, -4, "_rjem_sdallocx", 0x64DF4A0, "sdallocx GOT slot"),
    (0x563, PC32, -4, "ARGUMENTS", 0x64F01C0, "LazyLock"),
    (0x579, PC32, 20, "ARGUMENTS", 0x64F01D8, "LazyLock once state"),
    (0x580, PC32, -4, ".data.rel.ro", 0x63FE250, "call_once_force closure vtable"),
    (0x587, PC32, -4, ".data.rel.ro", 0x63FE278, "once.rs Location"),
    (0x597, GOTPCREL, -4, "Once4call", 0x64DF9F0, "Once::call GOT slot"),
    (0x5C3, PC32, -4, "", 0x646F278, "btree/map.rs Location"),
    (0x5C9, GOTPCREL, -4, "unwrap_failed", 0x64DF830, "unwrap_failed GOT slot"),
    (0x5DB, PLT32, -4, "drop_in_place", 0x452BDE0, "row slice drop (cleanup)"),
    (0x5E3, GOTPCREL, -4, "panic_in_cleanup", 0x64DF4C0, "panic_in_cleanup GOT slot"),
    (0x5F6, PLT32, -4, "drop_in_place", 0x452BDE0, "row slice drop (cleanup)"),
    (0x60A, GOTPCREL, -4, "_rjem_sdallocx", 0x64DF4A0, "sdallocx GOT slot"),
    (0x612, PLT32, -4, "_Unwind_Resume", 0x63F0A50, "_Unwind_Resume PLT"),
    (0x618, GOTPCREL, -4, "panic_in_cleanup", 0x64DF4C0, "panic_in_cleanup GOT slot"),
]
SLOTS = [(0x64DF4A0, 0x635DE30, "_rjem_sdallocx"), (0x64DF9F0, 0x5C87D50, "std Once::call"),
         (0x64DF830, 0x1680C10, "core::option::unwrap_failed"),
         (0x64DF4C0, 0x1680CAB, "core::panicking::panic_in_cleanup"),
         (0x64F01C0, 0x1568DE0, "LazyLock initializer (argument summary)")]
STRINGS = [(0x63FE278, b"library/std/src/sync/once.rs"), (0x646F278, b"library/alloc/src/collections/bt")]
CLONE_NAMED = "let validators = this.live.validators.clone();\n    let snapshot = Snapshot { validators, time: this.live.time };"
SOURCE_CONTROLS = [
    ("probe.rs", "this.by_epoch.len() > 1000", "this.by_epoch.len() > 999"),
    ("probe.rs", "this.live.validators.len() == 3", "this.live.validators.len() == 4"),
    ("probe.rs", "key < this.active", "key <= this.active"),
    ("probe.rs", "round.saturating_add(1)", "round.wrapping_add(1)"),
    ("probe.rs", "if this.next > round {", "if this.next >= round {"),
    ("probe.rs", CLONE_NAMED, "let snapshot = this.live.clone();"),
    ("probe.rs", "    let _ = cached_arguments();\n", ""),
    ("ty.rs", "- 719_163", "- 719_162"),
]


def named(obj):
    """Relocations of the function, section symbols named after their section."""
    text = next(s for s in obj.symbols if s[0] == NAME and s[1] == 2 and s[2])
    out = []
    for head in obj.heads:
        if head[1] == 4 and head[7] == text[2]:
            for at, info, addend in struct.iter_unpack("<QQq", obj.body(head)):
                symbol, kind, section, *_ = obj.symbols[info >> 32]
                if text[3] <= at < text[3] + text[4]:
                    out.append((at - text[3], info & 0xFFFFFFFF, addend, symbol if kind != 3 else obj.names[section]))
    return sorted(out)


def build(probe, types):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(probe)
        (folder / "ty.rs").write_text(types)
        for name, source, extra in (("ty", "ty.rs", []), ("p", "probe.rs", ["--extern", "ty=libty.rlib"])):
            subprocess.run(["rustc", "+1.95.0", *FLAGS, f"--crate-name={name}", *extra, source, "-o", f"lib{name}.rlib"],
                           cwd=folder, check=True, capture_output=True, text=True)
        objects = [base.Object(m) for m in base.members((folder / "libp.rlib").read_bytes())]
    hits = [(o.function(NAME)[0], named(o)) for o in objects if o.function(NAME)]
    require(len(hits) == 1, f"one definition of {NAME}")
    return hits[0]


def check_bindings(target, relocations):
    require(len(relocations) == len(PLAN), "relocation count")
    for (at, kind, addend, symbol), (offset, want, add, fragment, address, _) in zip(relocations, PLAN):
        require((at, kind, addend) == (offset, want, add) and fragment in symbol, f"relocation {at:#x} {symbol}")
        require(START + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"destination {at:#x}")


def check_slots(node):
    for slot, value, _ in SLOTS:
        require(node.relative(slot) == value, f"slot {slot:#x}")
    for location, text in STRINGS:
        require(text in node.read(node.relative(location), 96), f"location {location:#x}")


def masks_of(relocations):
    return [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]


def evaluate(node, found):
    code, relocations = found
    target = node.read(START, END - START)
    require(node.fdes({START})[START] == END - START, "FDE extent")
    require(len(code) == END - START, f"extent {len(code)}")
    check_bindings(target, relocations)
    masks = masks_of(relocations)
    result = compare(code, target, masks)
    require(result["relocation_qualified"], f"differs: {result['non_relocation_difference_offsets']}")
    return [dict(name=NAME, start=START, end=END, source_offset=0, source_body_sha256=digest(code),
                 target_body_sha256=digest(target), relocations=masks,
                 bindings=[dict(offset=o, target=hex(a), role=r) for o, _, _, _, a, r in PLAN],
                 comparison=result)], code


def byte_controls(node, row, code):
    """Each single-byte change outside a mask, and each moved destination, must be rejected."""
    target = node.read(START, END - START)
    masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
    changed = moved = 0
    for at in sorted(set(range(len(code))) - masked):
        bad = bytearray(code)
        bad[at] ^= 1
        require(not compare(bytes(bad), target, row["relocations"])["relocation_qualified"], "byte control")
        changed += 1
    plan = [(o, k, a, f) for o, k, a, f, _, _ in PLAN]
    for at, *_ in plan:
        bad = bytearray(target)
        bad[at] ^= 1
        require(base.rejected(lambda: check_bindings(bytes(bad), plan)), "destination control")
        moved += 1
    return changed, moved


def source_controls(node, probe, types):
    """Source edits that must stop the function from matching."""
    target = node.read(START, END - START)
    for file, before, after in SOURCE_CONTROLS:
        texts = {"probe.rs": probe, "ty.rs": types}
        require(texts[file].count(before) == 1, f"control anchor {before!r}")
        texts[file] = texts[file].replace(before, after)
        code, relocations = build(texts["probe.rs"], texts["ty.rs"])
        same = len(code) == len(target) and compare(code, target, masks_of(relocations))["relocation_qualified"]
        require(not same, f"source control survived: {after!r}")
        print(f"source control {file}: {before.strip()[:44]!r} -> {after.strip()[:44]!r}: {len(code)} bytes, rejected")
    return len(SOURCE_CONTROLS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = base.Node()
    check_slots(node)
    records_path, bodies_path = HERE / "records.json", HERE / "bodies.bin"
    if not args.static:
        probe, types = (HERE / "probe.rs").read_text(), (HERE / "ty.rs").read_text()
        first, second = build(probe, types), build(probe, types)
        require(first == second, "two builds differ")
        records, code = evaluate(node, first)
        if args.write:
            bodies_path.write_bytes(code)
            records_path.write_text(json.dumps(dict(
                schema_version=1, target_sha256=base.TARGET, flags=FLAGS, rustc="1.95.0",
                records=records), indent=1, sort_keys=True) + "\n")
    saved = json.loads(records_path.read_text())
    require(saved["target_sha256"] == base.TARGET, "record target")
    if not args.static:
        require(saved["records"] == records, "committed records differ from this rebuild")
    row = saved["records"][0]
    target = node.read(row["start"], row["end"] - row["start"])
    code = bodies_path.read_bytes()[:len(target)]
    require(digest(code) == row["source_body_sha256"] and digest(target) == row["target_body_sha256"], "body digest")
    require(compare(code, target, row["relocations"]) == row["comparison"], "stored comparison")
    check_bindings(target, [(o, k, a, f) for o, k, a, f, _, _ in PLAN])
    c = row["comparison"]
    print(f"{row['name']}: {row['start']:#x}..{row['end']:#x} {c['bytes']} bytes, {c['raw_equal_bytes']} raw equal, "
          f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside {len(row['relocations'])} relocations")
    print(f"slots checked: {len(SLOTS)} GOT/data slots, {len(STRINGS)} panic locations")
    changed, moved = byte_controls(node, row, code)
    print(f"controls rejected: {changed} byte changes, {moved} destinations")
    if not args.static:
        print(f"source controls rejected: {source_controls(node, probe, types)}")


if __name__ == "__main__":
    main()
