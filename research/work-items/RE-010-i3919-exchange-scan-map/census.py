"""RE-010 #3919. Offline #115 parallel scan row conversion. MIT."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from io import BytesIO

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from fde_extents import eh_frame_records, uleb

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-i3919-scan-map-"
MAP, DEDUP, TREE, SHRINK = 0x4dbf360, 0x5b2c9b0, 0x5164630, 0x580a550
INSERT, DRIFT, DEQUE, VEC, GUARD = 0x53e7f20, 0x4f43fc0, 0x4df0d10, 0x4defb40, 0x57c0250
RESUME = (4, "_Unwind_Resume", 0x63f0a50)
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
ALLOC = (9, "_rjem_malloc", 0x64df480)
ERROR = (9, "raw_vec12handle_error", 0x64df498)
COPY = (9, "memcpy", 0x64df508)
MOVE = (9, "memmove", 0x64df568)
RELATIVE = {0x64df4a0: 0x635de30, 0x64df480: 0x6355830, 0x64df490: 0x141e251,
            0x64df498: 0x141e264, 0x64df588: 0x635a7a0, 0x64efa28: 0x5cad7b0,
            0x64e8148: DRIFT, 0x64e55a8: 0x4f3e810}
FIELDS = {
    MAP: [(0x2d, 4, "8dedup_by", DEDUP), (0x6b, 4, "btree..map..BTreeMap", TREE),
          (0xa4, 4, "9shrink_to", SHRINK), (0xd2, 4, "insertion_sort_shift_left", INSERT),
          (0xe2, 9, "driftsort_main", 0x64e8148), (0xf4, 4, "vec_deque..VecDeque", DEQUE),
          (0xfc, *RESUME), (0x107, 4, "drop_in_place$LT$alloc..vec..Vec", VEC), (0x10f, *RESUME)],
    DEDUP: [(0xc8, *FREE), (0xdc, *FREE)],
    TREE: [(0x17, 4, "SpecFromIter", 0x5ad6c30), (0x58, *ALLOC), (0xca, 4, "bulk_push", 0x4cfabf0),
           (0x10b, *FREE), (0x132, 4, "insertion_sort_shift_left", INSERT),
           (0x147, 9, "handle_alloc_error", 0x64df490), (0x154, 9, "driftsort_main", 0x64e55a8),
           (0x168, 4, "drop_in_place", 0x51ba300), (0x170, *RESUME)],
    SHRINK: [(0x6c, *COPY), (0xa5, *COPY), (0xf0, *MOVE), (0x120, 9, "_rjem_realloc", 0x64df588),
             (0x133, *ERROR), (0x145, *FREE), (0x16c, 4, "shrink_to..Guard", GUARD), (0x174, *RESUME)],
    INSERT: [(0x41, 9, "memcmp", 0x64dfb50)],
    DRIFT: [(0x6b, *ERROR), (0x86, *ALLOC), (0xbf, 4, "drift4sort", 0x4f79900),
            (0xd8, *FREE), (0xf8, *ERROR), (0x109, 4, "drop_in_place", 0x4f305f0), (0x111, *RESUME)],
    DEQUE: [(i, *FREE) for i in (0x7a, 0xc2, 0xf3)],
    VEC: [(0x20, *FREE), (0x72, *FREE)],
    GUARD: [(0x64, *MOVE), (0x90, *COPY)],
}


COLLECT, TWIN = 0x5b335f0, 0x5b339a0
RELATIVE.update({0x64e4e70: 0x5bbc210, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab,
                 0x64bcae8: 0x43dae7})
COLLECT_FIELDS = [
    (87, 4, "FnOnce9call_once", 0x5bbd780), (109, 9, "global_registry", 0x64e4e70),
    (179, 4, "bridge_producer_consumer6helper", 0x5b389b0), (251, 2, ".data.rel.ro.", 0x64bcae8),
    (257, 9, "panic_const_add_overflow", 0x64df520), (330, *FREE), (520, *COPY), (538, *FREE),
    (592, 4, "do_reserve_and_handle", 0x5963a10), (817, 4, "do_reserve_and_handle", 0x5963a10),
    (855, 4, "drop_in_place", 0x5b163d0), (865, 4, "linked_list..LinkedList", 0x567a710),
    (880, 4, "drop_in_place", 0x5b163d0), (888, *RESUME),
    (901, 4, "linked_list..LinkedList", 0x567a710), (911, 4, "drop_in_place", 0x5b163d0),
    (919, *RESUME), (925, 9, "panic_in_cleanup", 0x64df4c0),
]


def collector(out, im):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "3", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", HERE/"collect/Cargo.toml", "--lib", "--target-dir",
                    out, "--", "-Csave-temps", "-Ccodegen-units=8"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    found = []
    for path in sorted((out/"release/deps").glob("scan.scan.*rcgu.o")):
        with path.open("rb") as file:
            elf = ELFFile(file)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if "FromParallelIterator" not in s.name or not s["st_size"]:
                    continue
                require(s["st_info"]["type"] == "STT_FUNC", "collector")
                func = read_symbol(elf, tab, s)
                loc = elf.get_section_by_name(func[2][3][3])
                r, = elf.get_section_by_name(".rela"+loc.name).iter_relocations()
                ref = tab.get_symbol(r["r_info_sym"])
                require((r["r_offset"], r["r_info_type"], r["r_addend"], ref["st_value"]) ==
                        (0, 1, 0, 0), "path relocation")
                raw = loc.data()
                n, line, col = struct.unpack("<8xQII", raw)
                require((n, line, col) == (85, 204, 1) and raw[:8] == bytes(8), "overflow Location")
                filename = elf.get_section(ref["st_shndx"]).data()[:n+1]
                p, q = im.offset(0x64bcae8), im.offset(0x43dae7)
                require(im.blob[p+8:p+24] == raw[8:] and filename == im.blob[q:q+n+1] and
                        filename.endswith(b"accum.rs\0"), "overflow file")
                found.append((func, dict(raw=raw.hex(), filename=filename.hex())))
    result, = found
    return result


def frame(data, at):
    size, = struct.unpack_from("<I", data, at)
    require(0 < size <= len(data)-at-4, "record bounds")
    return data[at:at+4+size]


def read_symbol(elf, table, sym):
    idx = sym["st_shndx"]
    sec = elf.get_section(idx)
    require(sym["st_size"] == sec.data_size and not sym["st_value"], "source extent")
    ops = []
    for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
        ref = table.get_symbol(r["r_info_sym"])
        name = ref.name
        if not name:
            require(ref["st_info"]["type"] == "STT_SECTION" and not ref["st_value"], "section")
            name = elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
        ops.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
    refs = {table.get_symbol(r["r_info_sym"])["st_shndx"]: r["r_offset"]
            for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
            if r["r_info_type"] == 2 and not r["r_addend"]}
    at = refs[idx]-8
    eh = elf.get_section_by_name(".eh_frame").data()
    pos = at+4-struct.unpack_from("<I", eh, at+4)[0]
    lsda = elf.get_section_by_name(".gcc_except_table."+sym.name)
    if lsda:
        require(refs[elf.get_section_index(lsda.name)] == at+17, "LSDA PC32")
        slot = "DW.ref.rust_eh_personality"
        require(refs[elf.get_section_index(".data."+slot)] == pos+19, "CIE PC32")
        entry, = elf.get_section_by_name(".rela.data."+slot).iter_relocations()
        require((entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (0, 1, 0)
                and table.get_symbol(entry["r_info_sym"]).name == "rust_eh_personality", "personality")
    return sym.name, sec.data(), ops, frame(eh, pos), frame(eh, at), lsda.data() if lsda else b""


def build(out, probe, control=False):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "1", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe/"Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    objects = sorted(p for p in (out/"release/deps").glob("exch.*rcgu.o")
                     if p.name.startswith(("exch.exch.", "exch.base-")))
    defs = {}
    for path in objects:
        with path.open("rb") as file:
            elf = ELFFile(file)
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                    defs.setdefault(s.name, []).append(path)
    root, = [name for name in defs if "4exch8rows_map17" in name]
    pending = {MAP: root}
    found = {}
    for a in [MAP, DEDUP] if control else FIELDS:
        name = pending[a]
        path, = defs[name]
        with path.open("rb") as file:
            elf = ELFFile(file)
            table = elf.get_section_by_name(".symtab")
            sym, = table.get_symbol_by_name(name)
            found[a] = read_symbol(elf, table, sym)
        if a in (MAP, SHRINK):
            for (_, _, _, ref), (_, _, _, dest) in zip(found[a][2], FIELDS[a], strict=True):
                if dest == 0x64e8148:
                    dest = DRIFT
                if dest in FIELDS:
                    pending[dest] = ref
    return found


def unwind(im, row, cie, fde, table):
    a = row["start"]
    linked_cie, linked = bytearray(cie), bytearray(fde)
    require(fde[8:12] == bytes(4) and struct.unpack_from("<IB", fde, 12) ==
            (row["end"]-a, 4 if table else 0), "unwind extent")
    struct.pack_into("<Ii", linked, 4, row["fde"]+4-row["cie"], a-row["fde"]-8)
    calls = []
    if table:
        if a in (COLLECT, TWIN):
            require(table[:4].hex() == "ff9b3d01" and len(table) == 68, "collector LSDA")
            header = 4
        else:
            require(table[:3].hex() == "ffff01", "LSDA format")
            header = 3
        require(fde[17:21] == bytes(4), "LSDA address")
        n, at = uleb(table, header, len(table))
        end = n+at
        while at < end:
            site = []
            for _ in range(4):
                value, at = uleb(table, at, end)
                site.append(value)
            calls.append(site)
        p = im.offset(row["lsda"])
        require(im.blob[p:p+len(table)] == table, "LSDA")
        struct.pack_into("<i", linked_cie, 19, 0x64efa28-row["cie"]-19)
        struct.pack_into("<i", linked, 17, row["lsda"]-row["fde"]-17)
    else:
        require(row["lsda"] is None, "unexpected LSDA")
    require(frame(im.blob, im.offset(row["cie"])) == linked_cie and
            frame(im.blob, im.offset(row["fde"])) == linked, "unwind placement")
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), placed_cie=linked_cie.hex(),
                placed_fde=linked.hex(), lsda=table.hex(), sites=calls)


def check(im, rows, a, func):
    name, body, ops, cie, fde, table = func
    row = rows[a]
    pos = im.offset(a)
    target = im.blob[pos:pos+row["end"]-a]
    fields = FIELDS[VEC] if a == 0x5b163d0 else FIELDS.get(a, COLLECT_FIELDS)
    if a == TWIN:
        fields = [(o, k, role, 0x5b3aea0 if o == 179 else dest) for o, k, role, dest in fields]
    require(len(ops) == len(fields) and len(body) == len(target), "extent or operand count")
    masks = [dict(offset=i, width=4, kind=k, addend=d) for i, k, d, _ in ops]

    def valid(blob, relocs):
        linked = bytearray(body)
        for (i, k, d, s), (j, kind, role, dest) in zip(relocs, fields, strict=True):
            if (i, k, d) != (j, kind, -4) or role not in s or body[i:i+4] != bytes(4):
                return False
            struct.pack_into("<i", linked, i, dest+d-a-i)
        return linked == blob

    require(valid(target, ops), "placement "+hex(a))
    require(not valid(target[:-1], ops) and not valid(target+b"x", ops), "extent mutation")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "corruption")
    for i, (o, k, d, s) in enumerate(ops):
        for bad in [(o, k, d, "wrong"), (o, k, d+1, s)]:
            require(not valid(target, ops[:i]+[bad]+ops[i+1:]), "operand mutation")
    candidates = []
    if a in (MAP, DEDUP):
        mask = {i for o, *_ in ops for i in range(o, o+4)}
        for r in rows.values():
            if r["end"]-r["start"] != len(body):
                continue
            p = im.offset(r["start"])
            if all(i in mask or im.blob[p+i] == v for i, v in enumerate(body)):
                destinations = [r["start"]+o+4+struct.unpack_from("<i", im.blob, p+o)[0] for o, *_ in ops]
                candidates.append(dict(start=r["start"], destinations=destinations))
        require(sorted(r["start"] for r in candidates) ==
                ([0x3cc5ab0, MAP, 0x4dbfd70] if a == MAP else [0x2319070, DEDUP]), "copies")
    stats = compare(body, target, masks)
    frames = unwind(im, row, cie, fde, table)
    print(hex(a), "raw", stats["raw_equal_bytes"], "outside", stats["equal_non_relocation_bytes"],
          "placed", len(body), "CIE FDE LSDA", len(cie), len(fde), len(table), frames["sites"])
    return dict(start=a, end=row["end"], symbol=name, source_body_sha256=digest(body),
                target_body_sha256=digest(target), target_hex=target.hex(), comparison=stats,
                operands=ops, relocations=masks, fields=fields, frames=frames, candidates=candidates,
                rejected=dict(bytes=len(body), extents=2, symbols=len(ops), addends=len(ops)))


def callers(im):
    base, text = im.text_bytes()
    hits = []
    for op in (b"\xe8", b"\xe9"):
        pos = text.find(op)
        while 0 <= pos <= len(text)-5:
            dest = base+pos+5+struct.unpack_from("<i", text, pos+1)[0]
            if dest in (MAP, DEDUP):
                require(op == b"\xe8", "jump")
                hits.append((base+pos, dest))
            pos = text.find(op, pos+1)
    require(hits == [(0x4dbf38c, DEDUP), (0x54a87e5, MAP), (0x54a8865, MAP)], "callers")
    result = []
    for start, collect in [(0x54a8780, 0x5b335f0), (0x54a8800, 0x5b339a0)]:
        require(im.exact_fde(start) == (start, start+117), "caller FDE")
        p = im.offset(start)
        b = im.blob[p:p+117]
        require(b[0x4d:0x5b].hex() == "4c8d742440488d7424284c89f7e8" and
                start+0x5f+struct.unpack_from("<i", b, 0x5b)[0] == collect and
                b[0x5f:0x66].hex() == "4889df4c89f6e8" and b[0x6a:0x6d].hex() == "4889d8", "handoff")
        result.append(dict(start=start, collect=im.exact_fde(collect), site=start+0x65, body=b.hex()))
    return result


def slots(im):
    rel = im.relative()
    require(all(rel[k] == v for k, v in RELATIVE.items()), "relative slots")
    elf = ELFFile(BytesIO(im.blob))
    section = elf.get_section_by_name(".rela.dyn")
    names = elf.get_section(section["sh_link"])
    funcs = {r["r_offset"]: names.get_symbol(r["r_info_sym"]).name for r in section.iter_relocations()
             if r["r_info_type"] == 6 and not r["r_addend"] and
             r["r_offset"] in (0x64df508, 0x64df568, 0x64dfb50)}
    require(funcs == {0x64df508: "memcpy", 0x64df568: "memmove", 0x64dfb50: "memcmp"}, "GLOB_DAT")
    return dict(relative=RELATIVE, glob_dat=funcs)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet+"/bodies.bin", packet+"/census.json"
    windows = []
    for i, row in enumerate(records):
        a = row["start"]
        require(a == (MAP, DEDUP, COLLECT)[i], "only selected windows")
        label = ("Exchange state scan L1Map from 48-byte rows" if a == MAP else
                 "Vec::dedup_by for exchange state scan, 20-byte key and 16-byte value elements")
        dep = {MAP: None, DEDUP: "rust-alloc", COLLECT: "vendored-crates"}[a]
        kind = {MAP: "Rust 1.95.0 clean-room L1Map probe", DEDUP: "Rust 1.95.0 alloc",
                COLLECT: "Rayon 1.10.0 with IndexMap 2.7.1"}[a]
        if a == COLLECT:
            label = "Rayon FromParallelIterator of 48-byte state scan rows"
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), label=f"{label} ({a:#x})",
                            component="exchange", dependency=dep,
                            target="node115", start=a, end=row["end"], target_body_sha256=row["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=row["source_offset"],
                                        length=row["end"]-a, body_sha256=row["source_body_sha256"]),
                            source_kind=kind,
                            boundary_basis="Exact #115 FDE, E8 caller, complete STT_FUNC and placed unwind",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = load_image(expected=TARGET)
    print("node115", TARGET)
    refs, got = callers(im), slots(im)
    rows = {r["start"]: r for r in eh_frame_records(im.blob)[1]}
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as work:
        d = Path(work)
        funcs = build(d/"first", HERE/"probe")
        require(funcs == build(d/"second", HERE/"probe"), "rebuild")
        scan, location = collector(d/"scan1", im)
        require((scan, location) == collector(d/"scan2", im), "collector rebuild")
        print("two clean builds agree, direct map sites", [hex(r["site"]) for r in refs])
        alt = d/"probe"
        shutil.copytree(HERE/"probe", alt)
        for crate in ("base", "exch"):
            src = alt/crate/"src/lib.rs"
            src.write_text(src.read_text(encoding="utf-8").replace("Vec<[u64; 2]>", "Vec<u64>"), encoding="utf-8")
        narrow = build(d/"narrow", alt, True)
    records, controls, bodies = [], [], bytearray()
    for a, func in funcs.items():
        entry = check(im, rows, a, func)
        entry["source_offset"] = len(bodies)
        bodies.extend(func[1])
        (records if a in (MAP, DEDUP) else controls).append(entry)
    selected = check(im, rows, COLLECT, scan)
    twin = check(im, rows, TWIN, scan)
    selected["source_offset"] = twin["source_offset"] = len(bodies)
    bodies.extend(scan[1])
    records.append(selected)
    require(selected["target_hex"] != twin["target_hex"], "distinct bindings")
    alternate_drop = check(im, rows, 0x5b163d0, funcs[VEC])
    alternate_drop["source_offset"] = next(x["source_offset"] for x in controls if x["start"] == VEC)
    controls.append(alternate_drop)
    negative = []
    for a, (name, data, ops, *_) in narrow.items():
        original = funcs[a][1]
        diffs = [(i, x, y) for i, (x, y) in enumerate(zip(original, data, strict=True)) if x != y]
        print("8-byte value elements", hex(a), diffs)
        require([r[:3] for r in ops] == [r[:3] for r in funcs[a][2]], "control fields")
        require(diffs == ([] if a == MAP else [(195, 4, 3), (428, 4, 3)]), "element scales")
        negative.append(dict(start=a, symbol=name, body=data.hex(), operands=ops, differences=diffs))
    doc = dict(target_sha256=TARGET, records=records, helpers=controls, twin=twin, overflow=location, slots=got, callers=refs, narrow=negative)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.save:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
