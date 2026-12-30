"""Reconstruct the eight held-out Zstandard census bodies from source and non-text bindings."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import tomllib

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SOURCE = PACKET.parent / "RE-002-node115-zstd-source-link"
REPLAY = "0d06b22022a5b3fd31fd5d530df41d8a18f8584304d8cf4d98839fb0c457ac58"
PRIOR = "e4914876a7f3f917cfc95a298152b49f6d18ab8d0fac8705fe90f535921eb435"
RDB_LOCK = "00bd7568073f0d0a3845f06f47dfb9aa7339b3123284688253f0427ddbc5391a"


RDB_LIBS = {
    "librocksdb.a": "932ae219fa902027d7e62c676642801e8b44d7eabffd4803b0074de04a1fc477",
    "libsnappy.a": "9e2209344ec444814762d98895538b87f995bc5f167c9b0a6c0641f7e40ff5db",
}

if sha256((SOURCE / "rebuild.py").read_bytes()).hexdigest() != REPLAY:
    raise ValueError("original placement pass")
first = SimpleNamespace(**runpy.run_path(str(SOURCE / "rebuild.py")))
require, digest = first.require, first.digest


def bss_slots(elf):
    """Collect only GOT entries with R_X86_64_RELATIVE addends inside .bss."""
    got = elf.get_section_by_name(".got")
    bss = elf.get_section_by_name(".bss")
    require(bss["sh_type"] == "SHT_NOBITS", "BSS section type")

    def contains(section, va):
        return section["sh_addr"] <= va < section["sh_addr"] + section["sh_size"]

    return {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8 and contains(got, r["r_offset"]) and contains(bss, r["r_addend"])}


def anchor(elf, rdb, tmp, cache):
    """Infer the end of the preceding RocksDB and Snappy BSS from a separate static link."""
    lock = (first.MANIFEST.parent / "rocksdb0210/Cargo.lock").read_bytes()
    require(digest(lock) == RDB_LOCK, "RocksDB manifest lock")
    package, = [p for p in tomllib.loads(lock.decode())["package"] if p["name"] == "librocksdb-sys"]
    crate = cache / f'librocksdb-sys-{package["version"]}.crate'
    require(digest(crate.read_bytes()) == package["checksum"], "RocksDB source archive")
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    libs = [rdb / name for name in RDB_LIBS]
    for lib in libs:
        require(digest(lib.read_bytes()) == RDB_LIBS[lib.name], "archive digest " + lib.name)
    roots = ["rocksdb_open", "rocksdb_get", "rocksdb_put", "rocksdb_close"]
    probe = tmp / "layout.elf"
    layout = tmp / "layout.map"
    subprocess.run([linker, "-flavor", "gnu", "-pie", "-e", roots[0], "--gc-sections",
                    "--unresolved-symbols=ignore-all", *["-u" + name for name in roots],
                    *libs, "-Map=" + str(layout), "-o", probe], check=True)
    linked = ELFFile(io.BytesIO(probe.read_bytes()))
    source = sorted(bss_slots(linked).items(), key=lambda item: item[1])[-4:]
    require(len(source) == 4, "RocksDB GOT anchors")
    target = bss_slots(elf)
    # Require a single match of both the slot offsets and the addend distances.
    ds = [(slot - source[0][0], va - source[0][1]) for slot, va in source]
    (slot, start), = [(slot, start) for slot, start in target.items()
                      if all(target.get(slot + s) == start + d for s, d in ds)]
    refs = [dict(got=slot + s, addend=start + d, slot_delta=s, addend_delta=d) for s, d in ds]
    bss = linked.get_section_by_name(".bss")
    end = bss["sh_addr"] + bss["sh_size"]
    cursor = source[0][1]
    entries = []
    for line in layout.read_text(encoding="utf-8").splitlines():
        if ":(.bss." not in line:
            continue
        addr, _, width, align, section = line.split(None, 4)
        va = int(addr, 16)
        if va < source[0][1]:
            continue
        member, name = re.search(r'\.a\(([^)]+)\):\((\.bss\..+)\)$', section).groups()
        require(first.align(cursor, int(align)) == va, "RocksDB input-section layout")
        size = int(width, 16)
        entries.append(dict(member=member, section=name, alignment=int(align), bytes=size,
                            offset=va - source[0][1]))
        cursor = va + size
    require(cursor == end and entries[-1]["member"].endswith("-snappy.o"), "Snappy tail extent")
    require({ref["addend_delta"] for ref in refs} <= {s["offset"] for s in entries}, "anchor sections")
    result = start + end - source[0][1]
    return result, dict(lock_sha256=RDB_LOCK, crate_sha256=package["checksum"], roots=roots,
                        anchors=refs, sections=entries, end=result)


def pool_helpers(objects, placed, public, frames):
    """Fit the referenced pool sections into the FDE gap after COVER_selectDict."""
    prev = placed["cover.o", ".text.COVER_selectDict"]
    cursor = frames[prev]["end"]
    refs = {symbol for (unit, name) in placed
            for _, _, symbol, _, _, _ in first.relocations(objects[unit], name)
            if symbol.startswith("POOL_")}
    helpers = []
    for section in objects["pool.o"].iter_sections():
        if not section.name.startswith(".text.") or section.name[6:] not in refs:
            continue
        cursor = first.align(cursor, section["sh_addralign"])
        key = "pool.o", section.name
        require(placed.setdefault(key, cursor) == cursor, "pool section order")
        require(public.setdefault(section.name[6:], cursor) == cursor, "pool public symbol")
        helpers.append(key)
        size = section["sh_size"]
        require(frames[cursor]["end"] == cursor + size, "pool helper FDE")
        cursor += size
    require(len(helpers) == 3 and first.align(cursor, 16) ==
            placed["zstd_v01.o", ".text.FSE_readNCount"], "pool helper extent")
    return helpers


def bss_layout(objects, placed, cursor):
    used = {(unit, section) for (unit, name) in placed
            for _, _, _, section, _, _ in first.relocations(objects[unit], name)
            if section and section.startswith(".bss.")}
    units = sorted({u for u, _ in used},
                   key=lambda u: min(va for (obj, _), va in placed.items() if obj == u))
    addresses, sections = {}, []
    for unit in units:
        for section in objects[unit].iter_sections():
            if (unit, section.name) not in used:
                continue
            require(section["sh_type"] == "SHT_NOBITS", "zero storage")
            cursor = first.align(cursor, section["sh_addralign"])
            addresses[unit, section.name] = cursor
            sections.append(dict(unit=unit, section=section.name, va=cursor, bytes=section["sh_size"],
                                 alignment=section["sh_addralign"]))
            cursor += section["sh_size"]
    require(len(sections) == len(used) == 4, "live Zstandard BSS")
    return addresses, sections


def fragment(section, value):
    raw = section.data()
    return raw[value:raw.index(0, value) + 1]


def strings(objects, placed, ro, base):
    """Infer the live byte-aligned string pool from independently unique whole strings."""
    sites = {}
    for unit, name in placed:
        for _, _, _, owner, value, _ in first.relocations(objects[unit], name):
            if not owner:
                continue
            section = objects[unit].get_section_by_name(owner)
            if section["sh_addralign"] != 1 or not section["sh_flags"] & 32:
                continue
            raw = fragment(section, value)
            if raw in sites:
                continue
            positions = []
            pos = -1
            while (pos := ro.find(b"\0" + raw, pos + 1)) >= 0:
                positions.append(base + pos + 1)
            sites[raw] = positions
    single = {s: hits[0] for s, hits in sites.items() if len(hits) == 1}
    lo = min(single.values())
    hi = max(va + len(s) for s, va in single.items())
    alternatives, entries = {}, []
    for raw, hits in sorted(sites.items()):
        only, = [va for va in hits if lo <= va and va + len(raw) <= hi]
        if len(hits) > 1:
            alternatives[raw] = only, min(va for va in hits if va != only)
        entries.append(dict(hex=raw.hex(), va=only, whole_hits=len(hits)))
    require(set(alternatives) == {b"\0", b" \0"}, "two ambiguous fragments")
    return alternatives, dict(first=lo, end=hi, fragments=entries)


def rebuild(objects, rdb, tmp, cache):
    raw = (first.ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == first.TARGET, "node #115")
    previous = (SOURCE / "linked-comparison.json").read_bytes()
    require(digest(previous) == PRIOR, "original cohort")
    todo = {entry["start"]: entry for entry in json.loads(previous)["unresolved"]}
    require(len(todo) == 8, "held-out cohort")
    rows = first.read_censuses()
    elf = ELFFile(io.BytesIO(raw))
    cursor, rdb_map = anchor(elf, rdb, tmp, cache)
    ts, rs = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
    text, base, ro, rb = ts.data(), ts["sh_addr"], rs.data(), rs["sh_addr"]
    frames = {r["start"]: r for r in first.fde_extents(raw)[1] if r["section"] == ".text"}
    extents = defaultdict(list)
    for va, frame in frames.items():
        extents[frame["end"] - va].append(va)
    placed, public, _ = first.text_placements(objects, extents, text, base, rows)
    helpers = pool_helpers(objects, placed, public, frames)
    bss, sections = bss_layout(objects, placed, cursor)
    short, pool = strings(objects, placed, ro, rb)
    data, _, _, pools, _ = first.read_only_run(objects, placed, ro, rb)
    plt, got, relative = first.imports(elf)
    data.update(first.pointer_tables(elf, objects, placed, public, relative)[0])
    data.update(bss)

    def link(unit, name, va):
        require(placed[unit, name] == va, "source placement")
        obj = objects[unit]
        code = obj.get_section_by_name(name).data()
        require(va + len(code) == frames[va]["end"], "complete FDE")
        fields, controls = [], {}
        for off, kind, symbol, owner, value, addend in first.relocations(obj, name):
            require(kind in (2, 4) or (kind == 42 and symbol in got and symbol not in public),
                    "unexpected source relocation")
            dest = first.resolve_field(unit, obj, symbol, owner, value, kind, placed, public, data,
                                       pools, ro, rb, plt, got)
            if dest is None:
                section = obj.get_section_by_name(owner)
                require(section["sh_addralign"] == 1 and section["sh_flags"] & 32, "string reference")
                dest, alternate = short[fragment(section, value)]
                controls[owner] = (dest, alternate)
            elif (unit, owner) in bss:
                controls[owner] = (dest, dest + 8)
            elif symbol in ("POOL_create", "POOL_free"):
                controls[symbol] = (dest, public["POOL_free" if symbol == "POOL_create" else "POOL_create"])
            fields.append([off, kind, symbol or owner, dest, addend])
        linked = first.apply_pc32(code, va, [(o, d, a) for o, _, _, d, a in fields])
        target = text[va - base:va - base + len(code)]
        require(linked == target, "raw mismatch at " + hex(va))
        wrong = []
        for reason, (dest, alternate) in sorted(controls.items()):
            candidate = first.apply_pc32(code, va, [(o, alternate if d == dest else d, a)
                                                     for o, _, _, d, a in fields])
            require(candidate != target, "alternate placement accepted")
            wrong.append(dict(binding=reason, destination=alternate, sha256=digest(candidate),
                              differences=[i for i, (x, y) in enumerate(zip(candidate, target)) if x != y]))
        build = dict(unit=unit, symbol=name[6:], fields=fields, controls=wrong)
        return code, linked, build

    witnesses = []
    for unit, name in helpers:
        va = placed[unit, name]
        _, candidate, build = link(unit, name, va)
        witnesses.append(dict(start=va, end=frames[va]["end"], fde=frames[va]["fde"],
                              sha256=digest(candidate), **build))
    image, records = bytearray(), []
    for va, missing in sorted(todo.items()):
        row = rows[va]
        unit = row["member"].split("-", 1)[1]
        source, linked, build = link(unit, ".text." + row["symbol"], va)
        require(digest(source) == row["source_body_sha256"], "source digest")
        require(digest(linked) == row["target_body_sha256"] and va + len(linked) == row["end"],
                "original target extent and digest")
        require({c["binding"] for c in build["controls"]} == set(missing["unresolved"]),
                "every original blocker has a negative control")
        records.append(dict(id=row["id"], start=va, end=row["end"], offset=len(image),
                            fde=frames[va]["fde"], sha256=digest(linked), unlinked_sha256=digest(source),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(source, linked)), builds=[build]))
        image.extend(linked)
    report = dict(target_sha256=first.TARGET, crate_sha256=first.CRATE, lock_sha256=first.LOCK,
                  prior_sha256=PRIOR, code_bytes=len(image), code_sha256=digest(image),
                  source_placement_fields=json.loads(previous)["source_placement_fields"],
                  preceding_layout=rdb_map, bss=sections, pool_helpers=witnesses, strings=pool,
                  records=records, unresolved=[])
    print(len(records), "newly matched bodies,", len(image), "code bytes,",
          sum(len(r["builds"][0]["fields"]) for r in records), "fixups,",
          sum(len(r["builds"][0]["controls"]) for r in records), "rejected bindings")
    return {"linked-code.bin": bytes(image),
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--toolchain", type=Path, required=True)
    parser.add_argument("--rdb-dir", type=Path, required=True, help="locked librocksdb.a and libsnappy.a")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        objects = first.build(args.toolchain.resolve(), Path(tmp), args.cache)
        outputs = rebuild(objects, args.rdb_dir.resolve(), Path(tmp), args.cache)
    for name, data in outputs.items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "rebuild changed " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
