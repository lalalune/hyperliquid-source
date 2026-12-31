#!/usr/bin/env python3
"""Rebuild base/ and probe.rs and compare the #115 staking delegate_rewards 0x3c37ae0.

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

FLAGS = ["--crate-type=rlib", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=4",
         "-Crelocation-model=pie"]
EDITIONS = dict(base="--edition=2024", p="--edition=2024")
BASE_FILES = ("base/lib.rs", "base/l1_map.rs")
NAME, START, END = "delegate_rewards", 0x3C37AE0, 0x3C38360
PC32, PLT32, GOTPCREL = 2, 4, 9
PLAN = [
    (0x1BF, PLT32, -4, "from_i", 0x3DB7410, "Vec from B-tree IntoIter (demotion)"),
    (0x24E, PLT32, -4, "dying_next", 0x3912AF0, "B-tree IntoIter::dying_next"),
    (0x2A3, PLT32, -4, "binary_search_by", 0x45539A0, "VecDeque::binary_search_by"),
    (0x2FC, PLT32, -4, "FromI", 0x388B2B0, "BTreeMap from_iter (promotion)"),
    (0x3BE, GOTPCREL, -4, "_rjem_sdallocx", 0x64DF4A0, "sdallocx GOT slot"),
    (0x419, PLT32, -4, "dying_next", 0x3912AF0, "B-tree IntoIter::dying_next"),
    (0x4D0, GOTPCREL, -4, "memcmp", 0x64DFB50, "memcmp GOT slot (tree search)"),
    (0x677, PLT32, -4, "or_default", 0x3F174C0, "Entry::or_default"),
    (0x711, GOTPCREL, -4, "ledger", 0x64E7E70, "token delegation ledger GOT slot"),
    (0x795, PLT32, -4, "Error", 0x3D08DF0, "error drop glue"),
    (0x7A3, PC32, -4, ".data.rel.ro", 0x6487460, "l1/src/qtys/mod.rs line record"),
    (0x7A9, GOTPCREL, -4, "report", 0x64E4EA8, "overflow report GOT slot"),
    (0x7DD, GOTPCREL, -4, "_rjem_sdallocx", 0x64DF4A0, "sdallocx GOT slot"),
    (0x864, GOTPCREL, -4, "_rjem_sdallocx", 0x64DF4A0, "sdallocx GOT slot"),
    (0x86E, PLT32, -4, "drop_in_place", 0x3CF9B60, "drop of the totals L1Map"),
    (0x876, PLT32, -4, "_Unwind_Resume", 0x63F0A50, "_Unwind_Resume PLT"),
    (0x87C, GOTPCREL, -4, "panic_in_cleanup", 0x64DF4C0, "panic_in_cleanup GOT slot"),
]
SLOTS = [(0x64DF4A0, 0x635DE30, "_rjem_sdallocx"), (0x64E7E70, 0x3C34FD0, "token delegation ledger"),
         (0x64E4EA8, 0x4524E40, "overflow report"), (0x64DF4C0, 0x1680CAB, "core panic_in_cleanup"),
         (0x6487460, 0x435910, "file name of the line record")]
LITERALS = [(0x435910, b"l1/src/qtys/mod.rs"), (0x6487468, struct.pack("<QI", 18, 835))]
SOURCE_CONTROLS = [
    ("probe.rs", "*totals_entry(&mut totals, user, flag)", "*totals.entry((user, flag))"),
    ("probe.rs", "totals_entry(&mut totals, user, flag)", "totals_entry(&mut totals, validator, flag)"),
    ("probe.rs", "Mode::Delegate(true) }", "Mode::Delegate(false) }"),
    ("probe.rs", "Ledger = 0x10b,\n    Last = 0x1a1,", "Ledger = 0x10b,\n    Last = 0x1a0,"),
    ("probe.rs", "Wide([u128; 6])", "Wide([u64; 13])"),
    ("probe.rs", "    #[inline(never)]\n    fn drop", "    fn drop"),
    ("probe.rs", "day: std::num::NonZeroI32", "day: i32"),
    ("probe.rs", "line: 835", "line: 836"),
    ("base/l1_map.rs", "    #[inline(never)]\n    pub fn or_default", "    pub fn or_default"),
    ("base/l1_map.rs", "    pub fn entry(&mut self", "    #[inline]\n    pub fn entry(&mut self"),
]
UNIT_CONTROLS = [3, 5]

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


def line_record(obj):
    """Name length and line number of the record passed to the overflow report."""
    at, _, addend, _ = next(r for r in named(obj) if r[3].startswith(".data.rel.ro"))
    text = next(s for s in obj.symbols if s[0] == NAME and s[1] == 2 and s[2])
    for head in obj.heads:
        if head[1] == 4 and head[7] == text[2]:
            for offset, info, _ in struct.iter_unpack("<QQq", obj.body(head)):
                if offset == text[3] + at:
                    _, _, section, value, _ = obj.symbols[info >> 32]
                    return obj.body(obj.heads[section])[value + addend + 4 + 8:][:12]
    raise ValueError("line record")


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at, value, shift = at + 1, value | (byte & 127) << shift, shift + 7
        if byte < 128:
            return value, at


def table_of(data):
    """Call sites and action bytes of one exception table; the type table must hold one null entry."""
    require(data[0] == 0xFF, "landing pad base")
    span, at = uleb(data, 2)
    end = at + span
    size, sites = uleb(data, at + 1)
    require(data[at] == 1 and data[end - 4:end] == bytes(4), "table encoding")
    rows, cursor = [], sites
    while cursor < sites + size:
        row = []
        for _ in range(4):
            value, cursor = uleb(data, cursor)
            row.append(value)
        rows.append(row)
    return rows, data[cursor:cursor + 2]


def program(fde):
    """Frame program of an FDE after its augmentation data, without trailing nop padding."""
    size, at = uleb(fde, 16)
    return fde[at + size:].rstrip(b"\0"), at


def unwind_of(obj):
    frames = next(h for h, n in zip(obj.heads, obj.names) if n == ".eh_frame")
    data, index = obj.body(frames), obj.heads.index(frames)
    text = next(s for s in obj.symbols if s[0] == NAME and s[1] == 2 and s[2])
    for head in obj.heads:
        if head[1] == 4 and head[7] == index:
            for offset, info, addend in struct.iter_unpack("<QQq", obj.body(head)):
                symbol = obj.symbols[info >> 32]
                size, cie = struct.unpack_from("<II", data, offset - 8)
                if symbol[2] == text[2] and symbol[3] + addend == text[3] and cie:
                    fde = data[offset - 8:offset - 4 + size]
                    table = obj.body(obj.heads[obj.names.index(".gcc_except_table." + NAME)])
                    return (program(fde)[0].hex(), *table_of(table))
    raise ValueError("FDE")


def node_unwind(node):
    header = next(s for s in node.sections if s["name"] == ".eh_frame_hdr")["address"]
    count, = struct.unpack("<I", node.read(header + 8, 4))
    frame = next(header + f for a, f in struct.iter_unpack("<ii", node.read(header + 12, 8 * count)) if header + a == START)
    size, = struct.unpack("<I", node.read(frame, 4))
    fde = node.read(frame, size + 4)
    code, at = program(fde)
    table = frame + at + struct.unpack_from("<i", fde, at)[0]
    return (code.hex(), *table_of(node.read(table, 96)))


def build(texts, units=4):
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
    hits = [(o.function(NAME)[0], named(o), o) for o in objects if o.function(NAME)]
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


def masks_of(relocations):
    return [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]


def evaluate(node, found):
    code, relocations, obj = found
    target = node.read(START, END - START)
    require(line_record(obj) == node.read(0x6487468, 12), "line record")
    require(unwind_of(obj) == node_unwind(node), "unwind program or exception table")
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
        code, relocations, obj = found
        return len(code) == len(target) and line_record(obj) == node.read(0x6487468, 12) and compare(
            code, target, masks_of(relocations))["relocation_qualified"]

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
        require(first[:2] == second[:2] and unwind_of(first[2]) == unwind_of(second[2]), "two builds differ")
        records, code = evaluate(node, first)
        frame, sites, actions = unwind_of(first[2])
        unwind = dict(program=frame, call_sites=sites, actions=actions.hex())
        if args.write:
            bodies_path.write_bytes(code)
            records_path.write_text(json.dumps(dict(
                schema_version=1, target_sha256=base.TARGET, flags=FLAGS, rustc="1.95.0",
                records=records, unwind=unwind), indent=1, sort_keys=True) + "\n")
    saved = json.loads(records_path.read_text())
    require(saved["target_sha256"] == base.TARGET, "record target")
    if not args.static:
        require(saved["records"] == records and saved["unwind"] == unwind, "committed records differ from this rebuild")
    row = saved["records"][0]
    target = node.read(row["start"], row["end"] - row["start"])
    code = bodies_path.read_bytes()[:len(target)]
    require(digest(code) == row["source_body_sha256"] and digest(target) == row["target_body_sha256"], "body digest")
    require(compare(code, target, row["relocations"]) == row["comparison"], "stored comparison")
    check_bindings(target, [(o, k, a, f) for o, k, a, f, _, _ in PLAN])
    c = row["comparison"]
    print(f"{row['name']}: {row['start']:#x}..{row['end']:#x} {c['bytes']} bytes, {c['raw_equal_bytes']} raw equal, "
          f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside {len(row['relocations'])} relocations")
    frame, sites, actions = node_unwind(node)
    require(saved["unwind"] == dict(program=frame, call_sites=sites, actions=actions.hex()), "stored unwind")
    print(f"unwind: {len(frame) // 2} frame program bytes, {len(sites)} call sites, {len(actions)} action bytes")
    print(f"slots checked: {len(SLOTS)} GOT/data slots, {len(LITERALS)} literals")
    changed, moved = byte_controls(node, row, code)
    print(f"controls rejected: {changed} byte changes, {moved} destinations")
    if not args.static:
        sources_rejected, units_rejected = source_controls(node, texts)
        print("source controls rejected: " + str(sources_rejected) + ", unit controls rejected: " + str(units_rejected))


if __name__ == "__main__":
    main()
