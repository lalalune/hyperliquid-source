#!/usr/bin/env python3
"""Rebuild base.rs and probe.rs and compare the #115 staking newest_epoch 0x36c8780.

  verify.py            rebuild twice, compare, run every source and flag control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json

PLAN rows: offset, kind, addend, symbol fragment, #115 destination, role.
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
         "-Ccodegen-units=2", "-Crelocation-model=pie"]
# Build device (README): ThinLTO import limit below the 99-instruction summary of the B-tree next.
PROBE_FLAGS = ["-Cllvm-args=-import-instr-limit=50"]
NAME, START, END = "newest_epoch", 0x36C8780, 0x36C8A05
PLT32 = 4
PLAN = [
    (0x111, PLT32, -4, "btree..map..Iter", 0x37C6220, "btree_map::Iter<u64, Snapshot>::next (first item)"),
    (0x244, PLT32, -4, "btree..map..Iter", 0x37C6220, "btree_map::Iter<u64, Snapshot>::next (fold loop)"),
]
# GOT slot of newest_epoch and the six call sites that use it (call qword ptr [rip+slot]).
GOT_SLOT = 0x64E50F0
GOT_CALLERS = [0x239912C, 0x2BDF977, 0x53446DC, 0x53448EC, 0x54A9D03, 0x54B6737]
USERS_4_7 = "".join(f"    pub fn user_{i}(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 {{ m.range(a..).map(|(k, v)| *k ^ v.0[{i % 6}]).sum::<u64>() }}\n" for i in range(4, 8))
SOURCE_CONTROLS = [
    ("base.rs", "    #[inline]\n    pub fn iter(&self)", "    pub fn iter(&self)"),
    ("probe.rs", ".max().copied()", ".copied().max()"),
    ("probe.rs", "history.iter().map(|(k, _)| k).max().copied()", "history.iter().map(|(k, _)| *k).max()"),
    ("probe.rs", USERS_4_7, ""),
]
FLAG_CONTROLS = [["-Cllvm-args=-import-instr-limit=99"], []]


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


def build(probe, types, probe_flags=PROBE_FLAGS):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(probe)
        (folder / "base.rs").write_text(types)
        for name, source, extra in (("base", "base.rs", []),
                                    ("p", "probe.rs", ["--extern", "base=libbase.rlib", *probe_flags])):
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
    require(node.relative(GOT_SLOT) == START, "GOT slot holds newest_epoch")
    for at in GOT_CALLERS:
        insn = node.read(at, 6)
        require(insn[:2] == bytes([0xFF, 0x15]) and at + 6 + struct.unpack_from("<i", insn, 2)[0] == GOT_SLOT,
                f"GOT call at {at:#x}")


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
        texts = {"probe.rs": probe, "base.rs": types}
        require(texts[file].count(before) == 1, f"control anchor {before!r}")
        texts[file] = texts[file].replace(before, after)
        code, relocations = build(texts["probe.rs"], texts["base.rs"])
        same = len(code) == len(target) and compare(code, target, masks_of(relocations))["relocation_qualified"]
        require(not same, f"source control survived: {after!r}")
        print(f"source control {file}: {before.strip()[:44]!r} -> {after.strip()[:44]!r}: {len(code)} bytes, rejected")
    for flags in FLAG_CONTROLS:
        code, relocations = build(probe, types, flags)
        same = len(code) == len(target) and compare(code, target, masks_of(relocations))["relocation_qualified"]
        require(not same, f"flag control survived: {flags}")
        print(f"flag control probe flags {flags}: {len(code)} bytes, rejected")
    return len(SOURCE_CONTROLS) + len(FLAG_CONTROLS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = base.Node()
    check_slots(node)
    records_path, bodies_path = HERE / "records.json", HERE / "bodies.bin"
    if not args.static:
        probe, types = (HERE / "probe.rs").read_text(), (HERE / "base.rs").read_text()
        first, second = build(probe, types), build(probe, types)
        require(first == second, "two builds differ")
        records, code = evaluate(node, first)
        if args.write:
            bodies_path.write_bytes(code)
            records_path.write_text(json.dumps(dict(
                schema_version=1, target_sha256=base.TARGET, flags=FLAGS, probe_flags=PROBE_FLAGS, rustc="1.95.0",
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
    print(f"GOT slot {GOT_SLOT:#x} holds {START:#x}; {len(GOT_CALLERS)} GOT call sites checked")
    changed, moved = byte_controls(node, row, code)
    print(f"controls rejected: {changed} byte changes, {moved} destinations")
    if not args.static:
        print(f"source controls rejected: {source_controls(node, probe, types)}")


if __name__ == "__main__":
    main()
