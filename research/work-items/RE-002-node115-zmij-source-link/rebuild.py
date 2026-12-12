"""Reproduce the complete four-function zmij cluster immediately preceding native BLST in node #115."""
import argparse
from collections import Counter
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
LINK = PACKET.parent / "RE-002-node115-rocksdb-snappy-source-link/rebuild.py"
if sha256(LINK.read_bytes()).hexdigest() != "879ff78e48e16b3e28a4a4af1fe17bba9912e01b4b9696e77de6dc11224920bd":
    raise ValueError("source linker changed")
db = SimpleNamespace(**runpy.run_path(str(LINK)))
require, digest = db.require, db.digest
CRATE = "29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b"
CORE = "ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2"
CENSUS = "08f67f5d5e55e50093f766f87a4ff858e8e9e589841c0fb3ed06578a7feccc5c"
INPUTS = {
    "vendor-overflow-census": ("2efba3065019b95e3dcea353d1312c2bd3daaea58cd527f6ee199dcd6f0cbd50",
                              "node115-ovf-vendor-", (235, 236)),
    "thinlto-wave3-census": ("b9807f834400a7801500bced0129b341b8973e7feb388a674678b7d5e28f0f63",
                            "node115-w3-thinlto-vendored-crates-", (421,)),
    "rust-tls-runtime-census": ("ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
                               "node115-rust-tls-rt-vendored-crates-", (299,)),
}


def compile_source(crate, tmp):
    db.checked(crate, CRATE)
    with tarfile.open(crate) as archive:
        archive.extractall(tmp, filter="data")
    source = tmp / "zmij-1.0.23"
    require((source / "LICENSE-MIT").read_bytes() == (PACKET / "LICENSE-MIT").read_bytes(), "upstream license")
    flags = ["rustc", "+1.95.0", "--crate-name", "zmij", "--edition", "2021", "--crate-type", "lib",
             "--emit=link", "-Copt-level=3", "-Coverflow-checks=yes", "-Cembed-bitcode=no", "-Cstrip=debuginfo",
             "--remap-path-prefix=" + str(source) + "=/home/ubuntu/hl/code_Mainnet/z_vendor/zmij", source / "src/lib.rs"]

    def compile_archive(name, extra):
        lib = tmp / name
        subprocess.run([*flags, *extra, "-o", lib], check=True)
        unit, = [u for u in subprocess.check_output(["ar", "t", lib], text=True).splitlines() if u.endswith(".o")]
        return unit, db.Object(subprocess.check_output(["ar", "p", lib, unit]))

    unit, obj = compile_archive("libzmij.rlib", [])
    _, single = compile_archive("single.rlib", ["-Ccodegen-units=1"])
    sizes = sorted(len(single.data(i)) for i, name in enumerate(single.names) if name.startswith(".text._ZN4zmij10to_decimal"))
    require(sizes == [697, 728], "single-codegen-unit control")
    return unit, obj, sizes


def read_rows(obj, frames):
    rows = {}
    for name, (expected, prefix, indices) in INPUTS.items():
        path = PACKET.parent / ("RE-002-node115-" + name) / "census.json"
        records = json.loads(db.checked(path, expected))["records"]
        for index in indices:
            r = records[index]
            va = r["start"]
            require(r["crate"] == "zmij" and not r["raw_equal"] and r["end"] == frames[va]["end"], "original FDE")
            i, = [i for i, s in enumerate(obj.names) if s.startswith(".text.") and
                  len(obj.data(i)) == r["end"] - va and digest(obj.data(i)) == r["source_body_sha256"]]
            rows[va] = (prefix + f"{va:x}", i, r)
    require(len(rows) == 4 and set(rows) == {v for v in frames if min(rows) <= v <= max(rows)}, "consecutive FDEs")
    return rows


def panic_slots(elf, helper_names, relative, frames, text, base, ro, rb):
    directory = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    lib = directory / "libcore-120cbae4e86ec454.rlib"
    db.checked(lib, CORE)
    unit, = [u for u in subprocess.check_output(["ar", "t", lib], text=True).splitlines() if u.endswith(".o")]
    obj = db.Object(subprocess.check_output(["ar", "p", lib, unit]))
    records = json.loads(db.checked(PACKET.parent / "RE-002-node115-std-census/census.json", CENSUS))["records"]
    row, = [r for r in records if r["symbol"].endswith("9panic_fmt")]
    fmt = row["start"]
    require(digest(text[fmt-base:row["end"]-base]) == row["target_body_sha256"], "panic_fmt anchor")
    lo, hi = db.bounds(elf, ".got")
    got = {slot: v for slot, v in relative.items() if lo <= slot < hi}
    fmt_slot, = [slot for slot, v in got.items() if v == fmt]
    destinations, helpers = {}, []
    for sym in sorted(helper_names):
        i, = [i for name, _, i, _ in obj.syms if name == sym]
        raw = obj.data(i)
        (p, kind, (_, _, j, val), a), (q, typ, (callee, _, _, _), b) = obj.relocations(i)
        require(kind == 2 and val == 0 and typ == 9 and callee == row["symbol"], "core panic helper fields")
        fragment = obj.data(j)
        occurrences, off = [], -1
        while (off := ro.find(fragment, off+1)) >= 0:
            occurrences.append(rb+off)
        options = []
        for addr in occurrences:
            for slot, v in got.items():
                if v in frames and frames[v]["end"] == v+len(raw):
                    code = db.prior.apply_pc32(raw, v, [(p, addr, a), (q, fmt_slot, b)])
                    if code == text[v-base:v-base+len(raw)]:
                        options.append((addr, slot, v, digest(code)))
        (addr, slot, v, checksum), = options
        destinations[sym] = slot
        helpers.append(dict(symbol=sym, literal=addr, got=slot, target=v, sha256=checksum))
    require(len(helpers) == 6, "all overflow panic helpers")
    return destinations, dict(panic_fmt=fmt, panic_fmt_got=fmt_slot, helpers=helpers)


def location_addresses(elf, obj, live, relative, ro, rb):
    section = elf.get_section_by_name(".data.rel.ro")
    base, data = section["sh_addr"], section.data()
    entries = []
    for i in sorted(live):
        source = obj.data(i)
        zero, size, line, col = struct.unpack("<QQII", source)
        (off, kind, (_, _, owner, value), addend), = obj.relocations(i)
        require(off == zero == 0 and kind == 1, "source file pointer")
        path = obj.data(owner)[value+addend:value+addend+size]
        require(ro.count(path) == 1, "unique source filename")
        filename = rb + ro.index(path)
        hits = [p for p, addr in relative.items() if addr == filename and base <= p <= base+len(data)-len(source)
                and data[p-base:p-base+len(source)] == source]
        entries.append(dict(section=i, path=path.decode(), line=line, column=col, candidates=sorted(hits)))
    start, = [v for v in entries[0]["candidates"] if all(v+24*n in r["candidates"] for n, r in enumerate(entries))]
    positions = {r["section"]: start+24*n for n, r in enumerate(entries)}
    alternate, = [v for v in entries[0]["candidates"] if v != start]
    require(len(entries) == 25, "all live source locations")
    return positions, entries[0]["section"], alternate, dict(first=start, end=start+24*len(entries), entries=entries)


def align_text(tmp, records, image, start):
    # An alignment-only terminal section provides the gap up to the first BLST function.
    lines = [".globl _start\n_start:\n"]
    for i, r in enumerate(records):
        lines.append(f'.section .text.s{i},"ax",@progbits\n.balign 16\n'
                     f'.incbin "code.bin",{r["offset"]},{r["end"]-r["start"]}\n')
    lines.append('.section .text.last,"ax",@progbits\n.balign 16\n.byte 0\n')
    (tmp / "code.bin").write_bytes(image)
    subprocess.run(["as", "--64", "-no-pad-sections", "-o", "code.o"], input="".join(lines),
                   cwd=tmp, text=True, check=True)
    root = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
    linker = root / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run([linker, "-flavor", "gnu", "--section-start=.text="+hex(start), "code.o", "-o", "layout"],
                   check=True, cwd=tmp)
    return ELFFile(io.BytesIO((tmp / "layout").read_bytes())).get_section_by_name(".text").data()[:-1]


def rebuild(args, tmp):
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    ts, rs = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
    text, base, ro, rb = ts.data(), ts["sh_addr"], rs.data(), rs["sh_addr"]
    unit, obj, control = compile_source(args.crate, tmp)
    rows = read_rows(obj, frames)
    pos = {i: v for v, (_, i, _) in rows.items()}
    fields = [r for i in pos for r in obj.relocations(i)]
    names = {sym for _, _, (sym, _, _, _), _ in fields if "panic_const" in sym}
    live = {j for _, _, (_, _, j, _), _ in fields if obj.names[j].startswith(".data.rel.ro.")}
    _, got, relative = db.prior.imports(elf)
    panic, helper_report = panic_slots(elf, names, relative, frames, text, base, ro, rb)
    got.update(panic)
    locations, shared, alternate, location_report = location_addresses(elf, obj, live, relative, ro, rb)
    pos.update(locations)
    table, = [i for i, s in enumerate(obj.names) if "STATIC_DATA" in s and s.startswith(".rodata.")]
    constants = obj.data(table)
    require(len(constants) == 17152 and ro.count(constants) == 1, "unique zmij constants")
    pos[table] = rb + ro.index(constants)
    records, image, counts = [], bytearray(), Counter()
    rejected = []
    for va, (identifier, i, row) in sorted(rows.items()):
        raw = obj.data(i)
        require(obj.sec[i][8] == 16, "source alignment")
        details, patches, other = [], [], []
        for off, kind, (sym, _, owner, value), addend in obj.relocations(i):
            require(kind in (2, 4, 9) and value == 0 and addend == -4, "source relocation form")
            dest = pos[owner] if owner else got[sym]
            patches.append((off, dest, addend))
            other.append((off, alternate if owner == shared else dest, addend))
            details.append([off, kind, sym or obj.names[owner], dest, addend])
            counts[kind] += 1
        code = db.prior.apply_pc32(raw, va, patches)
        alt = db.prior.apply_pc32(raw, va, other)
        if alt != code:
            rejected.append(dict(start=va, sha256=digest(alt),
                                 mismatches=[n for n, (x, y) in enumerate(zip(alt, code)) if x != y]))
        off, dest, addend = patches[0]
        negative = db.prior.apply_pc32(raw, va, [(off, dest+1, addend), *patches[1:]])
        target = text[va-base:row["end"]-base]
        require(code == target and negative != target and digest(target) == row["target_body_sha256"], "raw FDE")
        build = dict(unit=unit, symbol=obj.names[i][6:], section_index=i, fields=details, control_offset=off,
                     control_sha256=digest(negative))
        records.append(dict(id=identifier, start=va, end=row["end"], offset=len(image), fde=frames[va]["fde"],
                            sha256=digest(code), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)), builds=[build]))
        image.extend(code)
    require(len(rejected) == 2, "alternate location control")
    start = min(rows)
    full = align_text(tmp, records, image, start)
    stop = start + len(full)
    require(stop == 0x5d0ed60 and text[start-base:stop-base] == full, "continuous cluster to BLST")
    report = dict(target_sha256=db.prior.TARGET, crate_sha256=CRATE, core_sha256=CORE, std_census_sha256=CENSUS,
                  censuses=INPUTS, single_unit_decimal_sizes=control, code_bytes=len(image), code_sha256=digest(image),
                  text_layout=dict(start=start, end=stop, bytes=len(full), padding=len(full)-len(image),
                                   sha256=digest(full)), constants=dict(start=pos[table], bytes=len(constants),
                                                                     sha256=digest(constants)),
                  source_placement_fields=["offset", "ELF relocation type", "symbol or section", "destination VA", "addend"],
                  helpers=helper_report, locations=location_report, alternate_address=alternate,
                  alternate_failures=rejected, fixups=dict(sorted(counts.items())), records=records)
    return {"linked-code.bin": image, "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "different " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
