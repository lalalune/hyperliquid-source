"""Rebuild the node #115 LZ4 text interval directly from lz4-sys 1.9.4 objects."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
DB = PACKET.parent / "RE-002-node115-rocksdb-snappy-source-link"
LINK = "879ff78e48e16b3e28a4a4af1fe17bba9912e01b4b9696e77de6dc11224920bd"
CALLERS = "86a31e3bec91a69b8e58786cd9fc05d42eea1e2009b1f65f617417a417b8b45e"
LOCK = "c1ace13b79347838f4d47e015956db2810431859bd5c7d6184ab2eeb8db28188"
ARCHIVE = "2a8994638f01bd5e3b314fd1910daba063dc1bc997005feb3e3f2fb51597f376"
if sha256((DB / "rebuild.py").read_bytes()).hexdigest() != LINK:
    raise ValueError("source linker changed")
db = SimpleNamespace(**runpy.run_path(str(DB / "rebuild.py")))
require, digest = db.require, db.digest


def inputs():
    probe = db.WAVE / "lz4-194"
    db.checked(probe / "Cargo.toml", "7fa6c57b682afb3c3cd9ff25f68378abfdaf1c3065539368329abd63b192c5c9")
    db.checked(probe / "Cargo.lock", LOCK)
    rows = {}
    for name, expected in db.prior.CENSUSES.items():
        census = PACKET.parent / ("RE-002-node115-" + name) / "census.json"
        for row in json.loads(db.checked(census, expected))["records"]:
            if row["crate"] == "lz4-sys":
                va = row["start"]
                row.setdefault("id", f"node115-vendor-{va:x}")
                require(va not in rows, "duplicate census FDE")
                rows[va] = row
    require(len(rows) == 21 and sum(r["raw_equal"] for r in rows.values()) == 3, "original census scope")
    # Use only the undefined symbol names from source-built RocksDB. Ignore all call destinations.
    callers = json.loads(db.checked(DB / "linked-comparison.json", CALLERS))["records"]
    roots = sorted({f[2] for r in callers for b in r["builds"] for f in b["fields"] if f[2].startswith("LZ4_")})
    require(len(roots) == 14 and roots[0] == "LZ4_compressBound", "public LZ4 roots")
    return rows, roots


def probe(directory, roots, tmp):
    archive = directory / "liblz4.a"
    objects = dict(db.members(db.checked(archive, ARCHIVE)))
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

    def link(symbols):
        result = tmp / "layout"
        layout = tmp / "layout.map"
        subprocess.run([linker, "-flavor", "gnu", "-pie", "-e", symbols[0], "--gc-sections",
                        "--unresolved-symbols=ignore-all", *["-u" + n for n in symbols[1:]], archive,
                        "-Map=" + str(layout), "-o", result], check=True)
        return ELFFile(io.BytesIO(result.read_bytes())), layout.read_text().splitlines()

    _, negative = link([s for s in roots if s != "LZ4_freeStreamDecode"])
    require(sum(":(.text." in line for line in negative) == 25, "omitted freeStreamDecode")
    linked, lines = link(roots)
    mapped = {}
    for line in lines:
        if ":(.text." not in line or ".a(" not in line:
            continue
        addr, _, width, _, section = line.split(None, 4)
        unit, name = re.search(r"\.a\(([^)]+)\):\((.+)\)$", section).groups()
        i = objects[unit].byname[name]
        require(objects[unit].sec[i][5] == int(width, 16) and (unit, i) not in mapped, "LLD input")
        mapped[unit, i] = int(addr, 16)
    return linked, objects, mapped


def layout(objects, mapped, rows, frames):
    first = min(rows)
    anchor, = [v for (u, i), v in mapped.items() if digest(objects[u].data(i)) == rows[first]["source_body_sha256"]]
    shift = first - anchor
    placed = {k: v + shift for k, v in mapped.items()}
    reverse = {v: k for k, v in placed.items()}
    lo, hi = min(reverse), max(reverse)
    require(len(reverse) == len(placed) == 26 and set(reverse) == {va for va in frames if lo <= va <= hi},
            "all consecutive FDE starts")
    for va, (u, i) in reverse.items():
        require(frames[va]["end"] == va + objects[u].sec[i][5], "exact input extent")
        if va in rows:
            require(rows[va]["end"] == frames[va]["end"] and
                    digest(objects[u].data(i)) == rows[va]["source_body_sha256"], "original source hash")
    return placed, reverse, shift


def data_locations(objects, placed, ro, rb):
    locations, fragments = dict(placed), defaultdict(dict)
    tables = []
    for u, i in placed:
        obj = objects[u]
        for _, _, (_, _, owner, value), _ in obj.relocations(i):
            if not owner or (u, owner) in locations:
                continue
            data = obj.data(owner)
            require(obj.names[owner].startswith(".rodata."), "read-only source reference")
            if obj.sec[owner][2] & 16:
                width = obj.sec[owner][8]
                require(width in (8, 16), "merged constant width")
                offset = value - value % width
                fragment = data[offset:offset+width]
                if fragment not in fragments[width]:
                    sites = []
                    p = -1
                    while (p := ro.find(fragment, p + 1)) >= 0:
                        if (rb + p) % width == 0:
                            sites.append(rb + p)
                    require(sites, "missing merged fragment")
                    fragments[width][fragment] = sites
            else:
                require(ro.count(data) == 1 and not obj.relocations(owner), "unique data table")
                va = rb + ro.index(data)
                locations[u, owner] = va
                tables.append(dict(unit=u, section=obj.names[owner], start=va, bytes=len(data), sha256=digest(data)))
    pools, classes = {}, []
    for width, hits in sorted(fragments.items()):
        lo, hi = db.shortest(hits)
        entries = []
        for fragment, sites in sorted(hits.items()):
            va, = [v for v in sites if lo <= v <= hi]
            pools[False, width, fragment] = va
            entries.append(dict(hex=fragment.hex(), va=va, aligned_hits=len(sites)))
        classes.append(dict(width=width, first=lo, end=hi+width, fragments=entries))
    require(len(tables) == 3 and len(pools) == 22, "read-only coverage")
    return locations, pools, sorted(tables, key=lambda r: r["start"]), classes


def rebuild(args, tmp):
    rows, roots = inputs()
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    elf = ELFFile(io.BytesIO(node))
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    ts, rs = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
    text, base = ts.data(), ts["sh_addr"]
    linked, objects, mapped = probe(args.lz4_dir.resolve(), roots, tmp)
    placed, reverse, shift = layout(objects, mapped, rows, frames)
    locations, pools, tables, classes = data_locations(objects, placed, rs.data(), rs["sh_addr"])
    public = db.symbol_locations(objects, locations)
    plt = db.prior.imports(elf)[0]
    start, end = min(reverse), frames[max(reverse)]["end"]
    whole = bytearray(linked.get_section_by_name(".text").data())
    require(start == db.bounds(linked, ".text")[0] + shift and end == start + len(whole), "layout bounds")
    records, image, counts = [], bytearray(), Counter()
    total = 0
    for va, (unit, i) in sorted(reverse.items()):
        obj = objects[unit]
        raw = obj.data(i)
        details, fields = [], []
        for off, kind, (sym, _, owner, value), addend in obj.relocations(i):
            require(kind in (2, 4) and 1 <= off <= len(raw)-4, "PC32 or PLT32")
            dest, method = db.bind(unit, obj, sym, owner, value, kind, None, locations,
                                   public, pools, {}, plt, {}, {})
            counts[f"{kind}_{method}"] += 1
            fields.append((off, dest, addend))
            details.append([off, kind, sym or obj.names[owner], dest, addend])
        code = db.prior.apply_pc32(raw, va, fields)
        stop = frames[va]["end"]
        target = text[va-base:stop-base]
        require(code == target, "whole FDE " + hex(va))
        whole[va-start:stop-start] = code
        total += len(code)
        if va in rows:
            row = rows[va]
            require(digest(target) == row["target_body_sha256"] and row["raw_equal"] == (raw == target),
                    "census target hash and equality")
            if row["raw_equal"]:
                continue
            identifier = row["id"]
        else:
            identifier = f"node115-lz4-link-{va:x}"
        off, dest, addend = fields[0]
        negative = db.prior.apply_pc32(raw, va, [(off, dest+1, addend), *fields[1:]])
        require(negative != target, "wrong destination control")
        build = dict(unit=unit, symbol=obj.names[i][6:], section_index=i, fields=details,
                     control_offset=off, control_sha256=digest(negative))
        records.append(dict(id=identifier, start=va, end=stop, offset=len(image), fde=frames[va]["fde"],
                            sha256=digest(code), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)), builds=[build]))
        image.extend(code)
    require(len(records) == 23 and whole == text[start-base:end-base], "complete LZ4 text with padding")
    report = dict(target_sha256=db.prior.TARGET, lock_sha256=LOCK, archive_sha256=ARCHIVE,
                  census_sha256=db.prior.CENSUSES, rocksdb_report_sha256=CALLERS, roots=roots,
                  source_placement_fields=["offset", "ELF relocation type", "symbol or section", "destination VA", "addend"],
                  input_rows=len(rows), verified_prior_raw_equal=3, code_bytes=len(image), code_sha256=digest(image),
                  text_layout=dict(start=start, end=end, fdes=len(reverse), probe_delta=shift,
                                   dropped_freeStreamDecode_count=25, body_bytes=total,
                                   alignment_bytes=len(whole)-total, sha256=digest(whole)),
                  tables=tables, merge_classes=classes, fixups=dict(sorted(counts.items())), unresolved=[])
    header = json.dumps(report, indent=2, sort_keys=True)[:-2]
    body = ",\n".join(json.dumps(r, separators=(",", ":"), sort_keys=True) for r in records)
    manifest = (header + ',\n  "records": [\n' + body + '\n  ]\n}\n').encode()
    print(len(records), "additional FDEs,", len(image), "code bytes,", len(whole), "contiguous bytes")
    print(digest(whole), "complete text including alignment")
    return {"linked-code.bin": bytes(image), "linked-comparison.json": manifest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lz4-dir", type=Path, required=True, help="lz4-194 build output")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay differs for " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
