#!/usr/bin/env python3
"""Rebuild probe.rs and compare four complete #115 signer-admission functions.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json

The rebuild needs rustc 1.95.0 and the unpacked sources of three crates from a
Cargo registry (CARGO_HOME, ~/.cargo or /usr/local/cargo). Their digests are pinned.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
compare, digest, require, rejected = base.compare, base.digest, base.require, base.rejected

PC32, PLT32, GOTPCREL = 2, 4, 9
CRATES = [  # name, version, digest of src/, extra rustc arguments
    ("equivalent", "1.0.2", "76f75e44de3fb01f3590a86d53d98ec92d68f7e44785418570ee496d81c5c0dc", []),
    ("hashbrown", "0.15.4", "41fe4bde3395a10884618412844d01a04b128eb081650952e63c677f1659f4e4", []),
    ("indexmap", "2.10.0", "039ed3c0595049216799634a9f122707806b718fed45fe7ab88463f51f34293d",
     ["--cfg", 'feature="std"', "--extern", "equivalent=libequivalent.rlib",
      "--extern", "hashbrown=libhashbrown.rlib"]),
]
# Slot -> the address its R_X86_64_RELATIVE entry holds.
SLOTS = {
    0x64E7860: 0x36C2030, 0x64E4E38: 0x36C8430, 0x64DFFF8: 0x64EFC80,
    0x64E0000: 0x64EFCB0, 0x64DF9F0: 0x5C87D50,
}


def gate(table, stage, stage_name, vtable):
    """offset, kind, opcode bytes, symbol fragment, target address, role"""
    call, load = b"\xff\x15", b"\x48\x8b\x05"
    return [
        (0x2A, GOTPCREL, call, "signer_class", 0x64E7860, "signer class getter"),
        (0x41, PC32, b"\x48\x8d\x0d", ".rodata.admit", table, "class jump table"),
        (0x5C, GOTPCREL, call, "is_active_signer", 0x64E4E38, "active validator lookup"),
        (0x83, GOTPCREL, b"\x4c\x8b\x3d", "MAINNET_LISTED", 0x64DFFF8, "chain 3 set"),
        (0x98, PLT32, b"\xe8", stage_name, stage, "known-user stage"),
        (0x144, GOTPCREL, b"\x4c\x8b\x3d", "OTHER_LISTED", 0x64E0000, "other chains' set"),
        (0x171, GOTPCREL, load, "MAINNET_LISTED", 0x64DFFF8, "chain 3 set height"),
        (0x17A, GOTPCREL, load, "OTHER_LISTED", 0x64E0000, "other chains' set height"),
        (0x18B, PLT32, b"\xe8", "search", 0x149E4B0, "B-tree search (contract)"),
        (0x1C3, PC32, b"\x48\x8d\x0d", ".data.rel.ro", vtable, "initialiser closure vtable"),
        (0x1CA, PC32, b"\x4c\x8d\x05", ".data.rel.ro", vtable + 0x28, "Once::call_once_force source location"),
        (0x1DA, GOTPCREL, call, "Once4call", 0x64DF9F0, "std Once::call"),
    ]


STAGE = [
    (0x35, PLT32, b"\xe8", "3get", 0x4716B00, "IndexMap::get, agents"),
    (0x94, PLT32, b"\xe8", "4hash", 0x4717440, "IndexMap::hash, row members"),
    (0xC0, PLT32, b"\xe8", "4find", 0x3EE6740, "RawTable::find, row members"),
    (0x16F, PLT32, b"\xe8", "4hash", 0x4717440, "IndexMap::hash, second map"),
    (0x19F, PLT32, b"\xe8", "4find", 0x3EE69C0, "RawTable::find, second map"),
]
FUNCTIONS = {
    "admit_narrow": (0x4D907C0, 0x4D909A3, gate(0x914E98, 0x55FEDB0, "known_user_narrow", 0x64A7F68)),
    "admit_wide": (0x4D909B0, 0x4D90B93, gate(0x914EA8, 0x55FEB90, "known_user_wide", 0x64A7F68)),
    "known_user_narrow": (0x55FEDB0, 0x55FEFC4, STAGE),
    "known_user_wide": (0x55FEB90, 0x55FEDA4, STAGE),
}

# Source edits that must stop the named function from matching.
SOURCE_CONTROLS = [
    ("admit_narrow", "NotValidator = 0x7f", "NotValidator = 0x7e"),
    ("admit_narrow", "Refused = 0x81", "Refused = 0x82"),
    ("admit_narrow", "Wide([u128; 6])", "Wide([u64; 13])"),
    ("admit_narrow", "or_listed && is_listed(", "is_listed("),
    ("admit_narrow", "Chain::Mainnet => &MAINNET_LISTED", "Chain::Testnet => &MAINNET_LISTED"),
    ("admit_wide", "Exchange<{ 0xb70 / 8 }>", "Exchange<{ 0xb78 / 8 }>"),
    ("admit_wide", "rest: [u64; 2]", "rest: [u64; 1]"),
    ("known_user_narrow", "UnknownUser(Address) = 0x5b", "UnknownUser(Address) = 0x5c"),
    ("known_user_narrow", "|| self.in_second(user)", ""),
    ("known_user_narrow", "return Ok(owner);", "return Ok(user);"),
    ("known_user_wide", "Member([u64; 15])", "Member([u64; 14])"),
    ("known_user_wide", "Extra([u64; 10])", "Extra([u64; 11])"),
    ("known_user_wide", "[u8; 0x510 - 0xa8]", "[u8; 0x518 - 0xa8]"),
]


def tree_digest(folder):
    total = hashlib.sha256()
    for path in sorted(folder.rglob("*.rs")):
        total.update(f"{path.relative_to(folder)}\0{digest(path.read_bytes())}\n".encode())
    return total.hexdigest()


def registry():
    homes = [os.environ.get("CARGO_HOME"), Path.home() / ".cargo", "/usr/local/cargo"]
    for home in filter(None, homes):
        for index in sorted(Path(home).glob("registry/src/*")):
            if all((index / f"{name}-{version}").is_dir() for name, version, *_ in CRATES):
                return index
    raise SystemExit("equivalent 1.0.2, hashbrown 0.15.4 and indexmap 2.10.0 sources not found")


class Builder:
    def __init__(self, folder):
        self.folder, index = Path(folder), registry()
        for name, version, pinned, extra in CRATES:
            source = index / f"{name}-{version}/src"
            require(tree_digest(source) == pinned, f"{name} source digest {tree_digest(source)}")
            self.rustc("--edition=2021", "--cap-lints=allow", "--crate-type=rlib", f"--crate-name={name}",
                       *base.FLAGS[3:], *extra, str(source / "lib.rs"), "-o", f"lib{name}.rlib")

    def rustc(self, *arguments):
        done = subprocess.run(["rustc", "+1.95.0", "-L", ".", *arguments], cwd=self.folder,
                              capture_output=True, text=True)
        require(done.returncode == 0, done.stderr)

    def build(self, source):
        (self.folder / "probe.rs").write_text(source)
        self.rustc(*base.FLAGS, "--extern", "indexmap=libindexmap.rlib", "probe.rs", "-o", "libp.rlib")
        objects = [base.Object(m) for m in base.members((self.folder / "libp.rlib").read_bytes())]
        found = {}
        for name in FUNCTIONS:
            hits = [(o, o.function(name)) for o in objects if o.function(name)]
            require(len(hits) == 1, f"one definition of {name}")
            obj, (code, relocations) = hits[0]
            found[name] = code, named(obj, name, relocations), tables(obj, name)
        return found


def named(obj, name, relocations):
    """Name section symbols after their section, so local callees and data can be recognised."""
    text = next(s for s in obj.symbols if s[0] == name)
    head = next(h for h in obj.heads if h[1] == 4 and h[7] == text[2])
    sections = {}
    for at, info, _ in struct.iter_unpack("<QQq", obj.body(head)):
        symbol, kind, section, *_ = obj.symbols[info >> 32]
        sections[at - text[3]] = symbol if kind != 3 else obj.names[section]
    return [(at, kind, addend, sections[at]) for at, kind, addend, _ in relocations]


def tables(obj, name):
    """Function offsets listed by the jump table of a gate."""
    if f".rela.rodata.{name}" not in obj.names:
        return []
    body = obj.body(obj.heads[obj.names.index(f".rela.rodata.{name}")])
    return [addend - at for at, _, addend in struct.iter_unpack("<QQq", body)]


def check_bindings(name, target, relocations):
    """Every compiler relocation must have the planned kind, callee and target destination."""
    start, _, plan = FUNCTIONS[name]
    require(len(relocations) == len(plan), f"{name} relocation count")
    for (at, kind, addend, symbol), (offset, want, opcode, fragment, address, _) in zip(relocations, plan):
        require((at, kind, addend) == (offset, want, -4) and fragment in symbol, f"{name} relocation {at:#x} {symbol}")
        require(target[at - len(opcode):at] == opcode, f"{name} opcode {at:#x}")
        require(start + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination {at:#x}")


def check_data(node, jumps):
    """Slots, jump tables, closure vtable and once-call location in the node."""
    for slot, address in SLOTS.items():
        require(node.relative(slot) == address, f"slot {slot:#x}")
    for name, offsets in jumps.items():
        start, _, plan = FUNCTIONS[name]
        table = plan[1][4]
        stored = struct.unpack("<4i", node.read(table, 16))
        require([table + s - start for s in stored] == offsets, f"{name} jump table")
    vtable = FUNCTIONS["admit_narrow"][2][9][4]
    require(node.read(vtable, 24) == struct.pack("<QQQ", 0, 8, 8), "closure has no drop, one pointer")
    require(struct.unpack("<QII", node.read(vtable + 0x30, 16)) == (76, 219, 20), "once-call location")
    path = node.read(node.relative(vtable + 0x28), 76)
    require(path.endswith(b"library/std/src/sync/once.rs"), f"location file {path}")


def masks(relocations):
    return [dict(offset=r[0], width=4, kind=r[1], addend=-4) for r in relocations]


def evaluate(node, found):
    records, bodies, jumps = [], b"", {}
    for name, (start, end, plan) in FUNCTIONS.items():
        code, relocations, jump = found[name]
        target = node.read(start, end - start)
        require(len(code) == end - start, f"{name} extent {len(code)}")
        check_bindings(name, target, relocations)
        result = compare(code, target, masks(plan))
        require(result["relocation_qualified"], f"{name} differs: {result['non_relocation_difference_offsets']}")
        records.append(dict(
            name=name, start=start, end=end, source_offset=len(bodies), source_body_sha256=digest(code),
            target_body_sha256=digest(target), relocations=masks(plan),
            bindings=[dict(offset=p[0], target=hex(p[4]), role=p[5]) for p in plan], comparison=result))
        bodies += code
        if jump:
            jumps[name] = jump
    return records, bodies, jumps


def byte_controls(node, records, bodies):
    """Each single-byte change outside a mask, and each moved destination, must be rejected."""
    changed = moved = 0
    for row in records:
        name, plan = row["name"], FUNCTIONS[row["name"]][2]
        target = node.read(row["start"], row["end"] - row["start"])
        code = bodies[row["source_offset"]:row["source_offset"] + len(target)]
        masked = {p[0] + i for p in plan for i in range(4)}
        for at in sorted(set(range(len(code))) - masked):
            bad = bytearray(code)
            bad[at] ^= 1
            require(not compare(bytes(bad), target, row["relocations"])["relocation_qualified"], "byte control")
            changed += 1
        linked = [(p[0], p[1], -4, p[3]) for p in plan]
        check_bindings(name, target, linked)
        for at, *_ in linked:
            bad = bytearray(target)
            bad[at] ^= 1
            require(rejected(lambda: check_bindings(name, bytes(bad), linked)), "destination control")
            moved += 1
    return changed, moved


def source_controls(node, builder, source):
    for name, before, after in SOURCE_CONTROLS:
        require(source.count(before) == 1, f"control anchor {before!r}")
        code, relocations, _ = builder.build(source.replace(before, after))[name]
        start, end, _ = FUNCTIONS[name]
        target = node.read(start, end - start)
        same = (len(code) == len(target) and compare(code, target, masks(relocations))["relocation_qualified"]
                and not rejected(lambda: check_bindings(name, target, relocations)))
        require(not same, f"source control survived: {name}: {after!r}")
    return len(SOURCE_CONTROLS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = base.Node()
    extents = node.fdes({f[0] for f in FUNCTIONS.values()})
    require(extents == {s: e - s for s, e, _ in FUNCTIONS.values()}, "FDE extents")
    records_path, bodies_path = HERE / "records.json", HERE / "bodies.bin"
    with tempfile.TemporaryDirectory() as folder:
        if not args.static:
            source = (HERE / "probe.rs").read_text()
            builder = Builder(folder)
            found = builder.build(source)
            require(found == builder.build(source), "two builds differ")
            records, bodies, jumps = evaluate(node, found)
            if args.write:
                bodies_path.write_bytes(bodies)
                records_path.write_text(json.dumps(dict(
                    schema_version=1, target_sha256=base.TARGET, flags=base.FLAGS, rustc="1.95.0",
                    crates={n: dict(version=v, src_sha256=d) for n, v, d, _ in CRATES},
                    jump_tables=jumps, records=records), indent=1, sort_keys=True) + "\n")
        saved = json.loads(records_path.read_text())
        require(saved["target_sha256"] == base.TARGET, "record target")
        bodies = bodies_path.read_bytes()
        if not args.static:
            require(saved["records"] == records and saved["jump_tables"] == jumps,
                    "committed records differ from this rebuild")
        check_data(node, saved["jump_tables"])
        for row in saved["records"]:
            target = node.read(row["start"], row["end"] - row["start"])
            code = bodies[row["source_offset"]:row["source_offset"] + len(target)]
            require(digest(code) == row["source_body_sha256"] and digest(target) == row["target_body_sha256"],
                    "body digest")
            require(compare(code, target, row["relocations"]) == row["comparison"], "stored comparison")
            c = row["comparison"]
            print(f"{row['name']}: {row['start']:#x}..{row['end']:#x} {c['bytes']} bytes, "
                  f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside "
                  f"{len(row['relocations'])} relocations")
        changed, moved = byte_controls(node, saved["records"], bodies)
        print(f"controls rejected: {changed} byte changes, {moved} destinations", end="")
        print("" if args.static else f", {source_controls(node, builder, source)} source edits")


if __name__ == "__main__":
    main()
