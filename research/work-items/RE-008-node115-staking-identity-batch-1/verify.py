#!/usr/bin/env python3
"""Rebuild probe.rs and compare three complete #115 staking functions.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
FLAGS = ["--edition=2024", "--crate-type=rlib", "--crate-name=p", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Crelocation-model=pie"]
PLT32, GOTPCREL = 4, 9
SDALLOCX_SLOT, SDALLOCX = 0x64DF4A0, 0x635DE30

# symbol -> start, end, [(offset, kind, symbol fragment, target address, role)]
FUNCTIONS = {
    "validate_profile": (0x469B540, 0x469B725, [
        (0x1C1, GOTPCREL, "sdallocx", SDALLOCX_SLOT, "release name buffer"),
        (0x1D6, GOTPCREL, "sdallocx", SDALLOCX_SLOT, "release description buffer")]),
    "saturating_stake_sum": (0x4351DE0, 0x4351F56, [
        (0x134, PLT32, "tree_step", 0x37C4430, "B-tree cursor step (contract)")]),
    "drain_withdrawals": (0x3C3B790, 0x3C3B8D5, [
        (0x1D, PLT32, "split_off", 0x3CEC4E0, "split queue at now (contract)"),
        (0xF0, PLT32, "Matured", 0x3D70460, "collect matured rows (contract)"),
        (0x133, PLT32, "Paid", 0x3D5DFB0, "collect paid rows (contract)")]),
}

# Source edits that must stop the named function from matching.
SOURCE_CONTROLS = [
    ("validate_profile", "profile.name.len() > 50", "profile.name.len() > 51"),
    ("validate_profile", "profile.commission_bps > 100", "profile.commission_bps > 99"),
    ("validate_profile", "(allow_private_ip | is_global(profile.node_ip))",
     "(is_global(profile.node_ip))"),
    ("validate_profile", "o[3] != 9 && ", ""),
    ("validate_profile", "Commission = 0x132", "Commission = 0x133"),
    ("saturating_stake_sum", "total.saturating_add(stake)", "0"),
    ("saturating_stake_sum", "if carry {", "if !carry {"),
    ("drain_withdrawals", "prefix: [u64; 0x45]", "prefix: [u64; 0x46]"),
    ("drain_withdrawals", "std::mem::replace(&mut state.queue, later)", "later"),
    ("drain_withdrawals", "release_pending(&mut state.pending, row)",
     "release_pending(&mut state.balances, row)"),
]


class Object:
    """The few ELF64 relocatable fields this check needs."""

    def __init__(self, data):
        self.data = data
        offset, = struct.unpack_from("<Q", data, 0x28)
        size, count, names = struct.unpack_from("<HHH", data, 0x3A)
        heads = [struct.unpack_from("<IIQQQQIIQQ", data, offset + i * size) for i in range(count)]
        table = self.body(heads[names])
        self.heads = heads
        self.names = [self.text(table, h[0]) for h in heads]
        self.symbols = []
        for head in heads:
            if head[1] == 2:
                strings = self.body(heads[head[6]])
                for row in struct.iter_unpack("<IBBHQQ", self.body(head)):
                    self.symbols.append((self.text(strings, row[0]), row[1] & 15, row[3], row[4], row[5]))

    def body(self, head):
        return self.data[head[4]:head[4] + head[5]]

    @staticmethod
    def text(table, at):
        return table[at:table.index(b"\0", at)].decode()

    def function(self, name):
        for symbol, kind, section, value, size in self.symbols:
            if symbol == name and kind == 2 and section:
                code = self.body(self.heads[section])[value:value + size]
                relocations = [
                    (at - value, info & 0xFFFFFFFF, addend, self.symbols[info >> 32][0])
                    for head in self.heads if head[1] == 4 and head[7] == section
                    for at, info, addend in struct.iter_unpack("<QQq", self.body(head))
                    if value <= at < value + size]
                return code, sorted(relocations)
        return None


def members(archive):
    """Yield the object members of a GNU ar archive."""
    require(archive[:8] == b"!<arch>\n", "rlib magic")
    at = 8
    while at < len(archive):
        size = int(archive[at + 48:at + 58])
        body = archive[at + 60:at + 60 + size]
        if body[:4] == b"\x7fELF" and struct.unpack_from("<H", body, 16)[0] == 1:
            yield body
        at += 60 + size + (size & 1)


def build(source):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "probe.rs", "-o", "libp.rlib"], cwd=folder,
                       check=True, capture_output=True, text=True)
        objects = [Object(m) for m in members((folder / "libp.rlib").read_bytes())]
    found = {}
    for name in FUNCTIONS:
        hits = [h for h in (o.function(name) for o in objects) if h]
        require(len(hits) == 1, f"one definition of {name}")
        found[name] = hits[0]
    return found


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        require(digest(self.data) == TARGET, "node #115 digest")
        self.sections = sections(self.data)

    def read(self, address, size):
        for s in self.sections:
            if s["flags"] & 2 and s["type"] != 8 and s["address"] <= address < s["address"] + s["size"]:
                at = s["offset"] + address - s["address"]
                return self.data[at:at + size]
        raise ValueError(f"unmapped {address:#x}")

    def fdes(self, starts):
        """Extents of the .eh_frame_hdr FDEs beginning at the given addresses."""
        header = next(s for s in self.sections if s["name"] == ".eh_frame_hdr")
        base = header["address"]
        count, = struct.unpack("<I", self.read(base + 8, 4))
        table = self.read(base + 12, 8 * count)
        result = {}
        for relative, frame in struct.iter_unpack("<ii", table):
            if base + relative in starts:
                raw = self.read(base + frame, 16)
                result[base + relative] = struct.unpack_from("<I", raw, 12)[0]
        return result

    def relative(self, slot):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        body = self.data[rela["offset"]:rela["offset"] + rela["size"]]
        return next(add for at, info, add in struct.iter_unpack("<QQq", body) if (at, info) == (slot, 8))


def check_bindings(name, target, relocations):
    """Every compiler relocation must have the planned kind, callee and target destination."""
    start, _, plan = FUNCTIONS[name]
    require(len(relocations) == len(plan), f"{name} relocation count")
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, plan):
        require((at, kind, addend) == (offset, want, -4) and fragment in symbol, f"{name} relocation")
        opcode = b"\xe8" if kind == PLT32 else b"\xff\x15"
        require(target[at - len(opcode):at] == opcode, f"{name} opcode")
        require(start + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination")


def rejected(action):
    try:
        action()
    except (ValueError, AssertionError):
        return True
    return False


def evaluate(node, found):
    records, bodies = [], b""
    extents = node.fdes({f[0] for f in FUNCTIONS.values()})
    for name, (start, end, plan) in FUNCTIONS.items():
        code, relocations = found[name]
        target = node.read(start, end - start)
        require(extents[start] == end - start, f"{name} FDE extent")
        require(len(code) == end - start, f"{name} extent {len(code)}")
        check_bindings(name, target, relocations)
        masks = [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]
        result = compare(code, target, masks)
        require(result["relocation_qualified"], f"{name} differs: {result['non_relocation_difference_offsets']}")
        records.append(dict(
            name=name, start=start, end=end, source_offset=len(bodies), source_body_sha256=digest(code),
            target_body_sha256=digest(target), relocations=masks,
            bindings=[dict(offset=o, target=hex(a), role=r) for o, _, _, a, r in plan], comparison=result))
        bodies += code
    return records, bodies


def byte_controls(node, records, bodies):
    """Each single-byte change outside a mask, and each moved destination, must be rejected."""
    changed = moved = 0
    for row in records:
        target = node.read(row["start"], row["end"] - row["start"])
        code = bodies[row["source_offset"]:row["source_offset"] + len(target)]
        masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        for at in sorted(set(range(len(code))) - masked):
            bad = bytearray(code)
            bad[at] ^= 1
            require(not compare(bytes(bad), target, row["relocations"])["relocation_qualified"], "byte control")
            changed += 1
        plan = [(o, k, -4, f) for o, k, f, _, _ in FUNCTIONS[row["name"]][2]]
        check_bindings(row["name"], target, plan)
        for at, *_ in plan:
            bad = bytearray(target)
            bad[at] ^= 1
            require(rejected(lambda: check_bindings(row["name"], bytes(bad), plan)), "destination control")
            moved += 1
    return changed, moved


def source_controls(node, source):
    for name, before, after in SOURCE_CONTROLS:
        require(source.count(before) == 1, f"control anchor {before!r}")
        found = build(source.replace(before, after))
        start, end, _ = FUNCTIONS[name]
        code, relocations = found[name]
        target = node.read(start, end - start)
        masks = [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]
        same = len(code) == len(target) and compare(code, target, masks)["relocation_qualified"]
        require(not same, f"source control survived: {name}: {after!r}")
    return len(SOURCE_CONTROLS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Node()
    require(node.relative(SDALLOCX_SLOT) == SDALLOCX, "sdallocx slot")
    records_path, bodies_path = HERE / "records.json", HERE / "bodies.bin"
    if not args.static:
        source = (HERE / "probe.rs").read_text()
        first, second = build(source), build(source)
        require(first == second, "two builds differ")
        records, bodies = evaluate(node, first)
        if args.write:
            bodies_path.write_bytes(bodies)
            records_path.write_text(json.dumps(dict(
                schema_version=1, target_sha256=TARGET, flags=FLAGS, rustc="1.95.0",
                records=records), indent=1) + "\n")
    saved = json.loads(records_path.read_text())
    require(saved["target_sha256"] == TARGET, "record target")
    bodies = bodies_path.read_bytes()
    if not args.static:
        require(saved["records"] == records, "committed records differ from this rebuild")
    for row in saved["records"]:
        target = node.read(row["start"], row["end"] - row["start"])
        code = bodies[row["source_offset"]:row["source_offset"] + len(target)]
        require(digest(code) == row["source_body_sha256"] and digest(target) == row["target_body_sha256"],
                "body digest")
        require(compare(code, target, row["relocations"]) == row["comparison"], "stored comparison")
        c = row["comparison"]
        print(f"{row['name']}: {row['start']:#x}..{row['end']:#x} {c['bytes']} bytes, {c['raw_equal_bytes']} raw equal, "
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside {len(row['relocations'])} relocations")
    changed, moved = byte_controls(node, saved["records"], bodies)
    print(f"controls rejected: {changed} byte changes, {moved} destinations", end="")
    print("" if args.static else f", {source_controls(node, source)} source edits")


if __name__ == "__main__":
    main()
