"""Recompile the finalization vote step and its four out-of-line map lookups.

The parent is compared with its 13 RELA fields masked. The four lookups only
relocate memcmp, whose GOT slot is resolved by name from .rela.dyn.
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
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE = 0x44d7b10, 1015
FLAGS = ["-C", "save-temps", "-C", "llvm-args=-import-instr-limit=40",
         "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
# Offset, RELA type, role, symbol fragment, destination observed in the target.
EDGES = [
    (0x068, 9, "validator", "validator", 0x36ca5b0),
    (0x149, 4, "tree key lookup", "search_tree", 0x35be450),
    (0x18d, 4, "flat terms lookup", "binary_search_by", 0x45541a0),
    (0x210, 4, "flat key lookup", "binary_search_by", 0x455a430),
    (0x275, 4, "tree terms lookup", "search_tree", 0x35be980),
    (0x2e6, 4, "vote", "vote", 0x3f0eb10),
    (0x32e, 2, "location 177:40", "", 0x648c3d0),
    (0x345, 4, "signatures", "signatures", 0x3689fd0),
    (0x357, 4, "release", "release", 0x3935fe0),
    (0x37b, 2, "location 178:45", "", 0x648c3e8),
    (0x395, 4, "votes", "votes", 0x36898b0),
    (0x3ad, 4, "release", "release", 0x3935fe0),
    (0x3ce, 4, "finish", "finish", 0x3ce0ac0),
]
LOOKUPS = {0x35be450: (272, [0x25]), 0x35be980: (272, [0x25]),
           0x455a430: (739, [0x50, 0xd3, 0x16b, 0x1f3, 0x2a0]),
           0x45541a0: (812, [0x50, 0xe8, 0x186, 0x220, 0x2ed])}
LOCATIONS = {0x32e: (177, 40), 0x37b: (178, 45)}
PATH = b"l1/src/bridge2.rs"


def build(tmp):
    """Every function section of every object that ThinLTO hands to the linker."""
    vendor = ROOT / "src/node-runtime/vendor"
    subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
                    "--config", f'source.vendored.directory="{vendor}"', "rustc", "--release",
                    "--offline", "--locked", "--manifest-path", HERE / "Cargo.toml",
                    "--target-dir", tmp, "--lib", "--", *FLAGS], cwd=ROOT, check=True)
    found = {}
    for path in sorted((tmp / "release/deps").glob("finalize_vote_probe.*.rcgu.o")):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        secs = sections(data)
        tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
        names, symbols = tables[".strtab"], []
        for at, info, _, sec, pos, size in struct.iter_unpack("<IBBHQQ", tables[".symtab"]):
            symbols.append((names[at:names.index(b"\0", at)].decode(), info & 15, sec, pos, size))
        for name, kind, sec, pos, size in symbols:
            if kind != 2 or not 0 < sec < len(secs):
                continue
            section = secs[sec]["name"]
            if size != secs[sec]["size"] or pos:
                continue
            rows = [(off, info & 0xffffffff, add, symbols[info >> 32][0]) for off, info, add in
                    struct.iter_unpack("<QQq", tables.get(".rela" + section, b""))]
            found.setdefault(name, []).append((tables[section], rows))
    return found


def single(found, name):
    item, = found[name]
    return item


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def table(name):
        return image[secs[name]["offset"]:secs[name]["offset"] + secs[name]["size"]]

    def read(va, size, section):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - size, "section extent")
        return image[sec["offset"] + delta:sec["offset"] + delta + size]

    dynamic = {off: (info, add) for off, info, add in struct.iter_unpack("<QQq", table(".rela.dyn"))}
    names, symbols = table(".dynstr"), table(".dynsym")

    def pointer(va):
        info, add = dynamic[va]
        require(info == 8, "relative relocation")
        return add

    slots = []
    for off, (info, _) in dynamic.items():
        if info & 0xffffffff == 6:
            at, = struct.unpack_from("<I", symbols, 24 * (info >> 32))
            if names[at:names.index(b"\0", at)] == b"memcmp":
                slots.append(off)
    memcmp, = slots

    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        found = build(Path(tmp))

    objects, report = bytearray(), dict(
        sha256=SHA, flags=FLAGS, memcmp_slot=memcmp, records=[], rustc=subprocess.check_output(
            ["rustc", "+1.95.0", "--version"], text=True).strip())

    def record(start, body, target, rows, result, **extra):
        size = len(body)
        flips = sorted({i * (size - 1) // 15 for i in range(16)} - {
            r["offset"] + i for r in rows for i in range(4)})
        for off in flips:
            bad = bytearray(body)
            bad[off] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "undetected flip")
        report["records"].append(dict(
            start=start, end=start + size, source_offset=len(objects), source_body_sha256=digest(body),
            target_sha256=digest(target), relocations=rows, comparison=result, flips_rejected=flips, **extra))
        objects.extend(body)

    # Parent: destinations are observed in the target, not predicted.
    require(bounds[START] == START + SIZE, "FDE extent")
    body, rela = single(found, "finalize_vote")
    target = read(START, SIZE, ".text")
    require(len(body) == SIZE and len(rela) == len(EDGES), "parent shape")
    rows, callees = [], {}
    for (off, kind, add, symbol), (want, want_kind, role, part, dest) in zip(sorted(rela), EDGES):
        require((off, kind, add) == (want, want_kind, -4) and part in symbol, "RELA " + role)
        require(body[off:off + 4] == bytes(4), "RELA input")
        seen = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        if kind == 9:
            require(body[off - 2:off] == b"\xff\x15", "indirect call")
            require(pointer(seen) == dest, "GOT slot")
        elif kind == 4:
            require(body[off - 1] == 0xe8 and seen == dest, "direct call")
            require(callees.setdefault(symbol, dest) == dest, "one callee per symbol")
        else:
            require(body[off - 3] in (0x48, 0x4c) and body[off - 2] == 0x8d and seen == dest, "location LEA")
            size, line, column = struct.unpack("<QII", read(seen + 8, 16, ".data.rel.ro"))
            require((line, column) == LOCATIONS[off], "location line")
            require(size == len(PATH) and read(pointer(seen), size, ".rodata") == PATH, "location file")
        if kind != 2:
            require(dest in bounds, "callee boundary")
        rows.append(dict(offset=off, width=4, kind=kind, addend=add, role=role,
                         observed_destination=seen))
    require(len(callees) == len(set(callees.values())) == 9, "distinct callees")
    result = compare(body, target, rows)
    require(result["relocation_qualified"] and not result["raw_equal"], "parent comparison")
    for i in range(len(rows)):
        require(not compare(body, target, rows[:i] + rows[i + 1:])["relocation_qualified"],
                "missing relocation undetected")
    record(START, body, target, rows, result, omissions_rejected=len(rows))

    # Lookups: the parent's own call edges select the instance for each address.
    shifts = 0
    for symbol, start in callees.items():
        if start not in LOOKUPS:
            continue
        size, offsets = LOOKUPS[start]
        require(bounds[start] == start + size, "lookup FDE extent")
        body, rela = single(found, symbol)
        require([r[0] for r in rela] == offsets, "lookup RELA")
        placed = bytearray(body)
        for off, kind, add, name in rela:
            require((kind, add, name) == (9, -4, "memcmp") and body[off:off + 4] == bytes(4), "memcmp RELA")
            struct.pack_into("<i", placed, off, memcmp + add - start - off)
        target = read(start, size, ".text")
        result = compare(placed, target, [])
        require(result["raw_equal"], "lookup comparison")
        for off in offsets:
            for delta in (-8, 8):
                bad = bytearray(placed)
                struct.pack_into("<i", bad, off, memcmp - 4 - start - off + delta)
                require(bytes(bad) != target, "undetected slot shift")
                shifts += 1
        record(start, bytes(placed), target, [], result, memcmp_fields=offsets,
               unlinked_sha256=digest(body))
    require(len(report["records"]) == 5, "record count")

    for path, data in [(HERE / "bodies.bin", bytes(objects)),
                       (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    flips = sum(len(r["flips_rejected"]) for r in report["records"])
    parent = report["records"][0]["comparison"]
    print(SHA, f"parent {parent['equal_non_relocation_bytes']}/{parent['non_relocation_bytes']} outside RELA,",
          f"{parent['raw_equal_bytes']} raw; 4 lookups {len(objects) - SIZE} bytes raw equal;",
          f"13 omissions, {shifts} slot shifts and {flips} flips rejected")


if __name__ == "__main__":
    main()
