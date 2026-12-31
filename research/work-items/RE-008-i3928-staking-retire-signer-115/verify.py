#!/usr/bin/env python3
"""Rebuild base/ and probe.rs and compare the #115 staking retire_signer 0x3c36ba0.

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

FLAGS = ["--crate-type=rlib", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=9",
         "-Crelocation-model=pie"]
EDITIONS = dict(base="--edition=2021", p="--edition=2024")
BASE_FILES = ("base/lib.rs", "base/l1_map/mod.rs", "base/l1_map/entry.rs")
NAME, START, END = "retire_signer", 0x3C36BA0, 0x3C374DD
PC32, PLT32, GOTPCREL = 2, 4, 9
PLAN = [
    (0x163, PC32, 20, "ARGUMENTS", 0x64F01D8, "LazyLock once state"),
    (0x172, PC32, -4, "ARGUMENTS", 0x64F01C0, "LazyLock"),
    (0x18E, PC32, 20, "ARGUMENTS", 0x64F01D8, "LazyLock once state"),
    (0x195, PC32, -4, ".data.rel.ro", 0x63FE250, "call_once_force closure vtable"),
    (0x19C, PC32, -4, ".data.rel.ro", 0x63FE278, "once.rs Location"),
    (0x1AC, GOTPCREL, -4, "Once4call", 0x64DF9F0, "Once::call GOT slot"),
    (0x215, PLT32, -4, "insert_entry", 0x370BED0, "BTreeMap<Address, ()> VacantEntry::insert_entry"),
    (0x2DC, PC32, 20, "ARGUMENTS", 0x64F01D8, "LazyLock once state"),
    (0x30A, GOTPCREL, -4, "memcmp", 0x64DFB50, "memcmp GOT slot (jailed search)"),
    (0x3DE, PLT32, -4, "from_iter", 0x3DB04C0, "Vec from B-tree IntoIter (demotion)"),
    (0x467, PLT32, -4, "dying_next", 0x3904F30, "B-tree IntoIter::dying_next"),
    (0x4B6, PLT32, -4, "binary_search_by", 0x455A9E0, "VecDeque::binary_search_by"),
    (0x520, PLT32, -4, "FromI", 0x3883600, "BTreeMap from_iter (promotion)"),
    (0x63A, PLT32, -4, "insert_mut", 0x4548F00, "VecDeque::insert_mut"),
    (0x65B, GOTPCREL, -4, "_rjem_sdallocx", 0x64DF4A0, "sdallocx GOT slot"),
    (0x6E7, PLT32, -4, "dying_next", 0x3904F30, "B-tree IntoIter::dying_next"),
    (0x735, GOTPCREL, -4, "memcmp", 0x64DFB50, "memcmp GOT slot (retired search)"),
    (0x89C, PLT32, -4, "insert_entry", 0x370D5E0, "BTreeMap<Address, Retired> VacantEntry::insert_entry"),
    (0x8D7, PC32, -4, "anon", 0x7C624D, "text Out of bounds access"),
    (0x8DE, PC32, -4, "anon", 0x647DC88, "l1_map/entry.rs Location"),
    (0x8E9, GOTPCREL, -4, "expect_failed", 0x64DF770, "expect_failed GOT slot"),
    (0x911, PLT32, -4, "_Unwind_Resume", 0x63F0A50, "_Unwind_Resume PLT"),
    (0x939, PLT32, -4, "_Unwind_Resume", 0x63F0A50, "_Unwind_Resume PLT"),
]
SLOTS = [(0x64DF4A0, 0x635DE30, "_rjem_sdallocx"), (0x64DF9F0, 0x5C87D50, "std Once::call"),
         (0x64DF770, 0x1680BD0, "core::option::expect_failed"),
         (0x64F01C0, 0x1568DE0, "LazyLock initializer (argument summary)")]
STRINGS = [(0x63FE278, b"library/std/src/sync/once.rs"), (0x647DC88, b"base/src/l1_map/entry.rs")]
LITERALS = [(0x7C624D, b"Out of bounds access")]
SOURCE_CONTROLS = [
    ("probe.rs", ".unwrap_or(0)", ".unwrap_or(1)"),
    ("probe.rs", "        let _ = cached_arguments();\n", ""),
    ("probe.rs", "self.jailed.insert(signer);", "self.jailed.insert(owner);"),
    ("probe.rs", "Retired { round, owner }", "Retired { round: round + 1, owner }"),
    ("base/l1_map/mod.rs", "const MIN_LARGE: usize = 32;", "const MIN_LARGE: usize = 31;"),
    ("base/l1_map/mod.rs", "const MAX_SMALL: usize = 64;", "const MAX_SMALL: usize = 63;"),
    ("base/l1_map/entry.rs", "    pub fn insert(self, value: V) -> &'a mut V", "    #[inline(always)]\n    pub fn insert(self, value: V) -> &'a mut V"),
]
UNIT_CONTROLS = [8, 10]


def sources():
    return dict((name, (HERE / name).read_text()) for name in ("probe.rs",) + BASE_FILES)


def check_literals(node):
    for address, text in LITERALS:
        require(node.read(address, len(text)) == text, "literal " + hex(address))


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


def build(texts, units=9):
    flags = [f for f in FLAGS if not f.startswith("-Ccodegen-units")] + ["-Ccodegen-units=" + str(units)]
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        for name, text in texts.items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(text)
        for name, source, extra in (("base", "base/lib.rs", []), ("p", "probe.rs", ["--extern", "base=libbase.rlib"])):
            subprocess.run(["rustc", "+1.95.0", *flags, EDITIONS[name], "--crate-name=" + name, *extra, source,
                            "-o", "lib" + name + ".rlib"], cwd=folder, check=True, capture_output=True, text=True)
        objects = [base.Object(m) for m in base.members((folder / "libp.rlib").read_bytes())]
    hits = [(o.function(NAME)[0], named(o)) for o in objects if o.function(NAME)]
    require(len(hits) == 1, "one definition of " + NAME)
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


def source_controls(node, texts):
    """Source edits and unit counts that must stop the function from matching."""
    target = node.read(START, END - START)

    def matches(found):
        code, relocations = found
        return len(code) == len(target) and compare(code, target, masks_of(relocations))["relocation_qualified"]

    for file, before, after in SOURCE_CONTROLS:
        require(texts[file].count(before) == 1, "control anchor " + repr(before))
        changed = dict(texts)
        changed[file] = changed[file].replace(before, after)
        found = build(changed)
        require(not matches(found), "source control survived: " + repr(after))
        print("source control " + file + ": " + repr(before.strip()[:44]) + " -> " + repr(after.strip()[:44])
              + ": " + str(len(found[0])) + " bytes, rejected")
    for units in UNIT_CONTROLS:
        found = build(texts, units)
        require(not matches(found), "unit control survived: " + str(units))
        print("unit control codegen-units=" + str(units) + ": " + str(len(found[0])) + " bytes, rejected")
    return len(SOURCE_CONTROLS), len(UNIT_CONTROLS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = base.Node()
    check_slots(node)
    check_literals(node)
    records_path, bodies_path = HERE / "records.json", HERE / "bodies.bin"
    if not args.static:
        texts = sources()
        first, second = build(texts), build(texts)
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
        sources_rejected, units_rejected = source_controls(node, texts)
        print("source controls rejected: " + str(sources_rejected) + ", unit controls rejected: " + str(units_rejected))


if __name__ == "__main__":
    main()
