"""RE-012 #3921. Approved builder reader and key projection, static node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
margin = runpy.run_path(str(HERE.parent / "RE-012-info-margin-rows-115/census.py"))
base, q, relocs, functions = (margin[k] for k in ("base", "q", "relocs", "functions"))
sha, require = q["sha"], q["require"]
ALLOC, FREE, ERROR, RESUME = (base[k] for k in ("ALLOC", "FREE", "ERROR", "RESUME"))
WINDOW_PREFIX = "node115-info-builder-keys-"
READER, COLLECT, NEXT, LOOKUP = 0x2EF4050, 0x2EE54F0, 0x2F07B70, 0x2EEAE10
ROOTS = {READER: "Read approved builders by owner", COLLECT: "Collect approved builder keys",
         LOOKUP: "IndexMap::get for approved builder owners"}
TREE = ("4next17", 4, NEXT)
PLAN = {
    READER: (310, "reader", [("3get17", 4, LOOKUP), ("spec_from_iter_nested", 4, COLLECT)]),
    COLLECT: (816, "spec_from_iter_nested", [TREE, ERROR, ALLOC, TREE, margin["GROW"], ERROR, FREE, RESUME]),
    NEXT: (500, "4next17", margin["PANIC"]),
    **{a: margin["PLAN"][a] for a in (0x2EF3770, 0x2EF3680)},
}


def bindings(node, objects, linked):
    elf = ELFFile(io.BytesIO(node.data))
    slots = {0x64E7090: READER, **dict.fromkeys(margin["LOCS"], 0x43A956)}
    dyn = elf.get_section_by_name(".rela.dyn")
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "reader and location RELATIVE")
    calls = {hex(i.address): i.bytes.hex() for i in node.instructions(0x2A4E390)
             if i.mnemonic == "call" and i.address + i.size + i.disp == 0x64E7090}
    require(len(calls) == 2, "guard calls")
    path = node.read(0x43A956, 95, ".rodata")
    require(path.endswith(b"collections/btree/navigate.rs"), "tree path")
    obj, sec = objects[linked[NEXT]]
    refs = [s for _, k, _, _, s in relocs(obj, sec.name) if k == 2]
    for sym, (a, coords) in zip(refs, margin["LOCS"].items(), strict=True):
        data = obj.get_section(sym["st_shndx"])
        (off, kind, _, add, text), = relocs(obj, data.name)
        require((off, kind, add, sym["st_value"]) == (0, 1, 0, 0), "panic path relocation")
        require(obj.get_section(text["st_shndx"]).data()[text["st_value"]:][:95] == path, "panic path")
        require(data.data() == node.read(a, 24, ".data.rel.ro") ==
                struct.pack("<QQII", 0, 95, *coords), "panic coordinates")
    return dict(calls=calls, guard=node.frame(0x2A4E390), slots=slots, common=base["bindings"](node),
                path=path.decode(), locations=margin["LOCS"])


def graph(node, folder):
    objects = functions(folder)
    links = {READER: "reader"}
    rows, scans = {}, {}
    for va, plan in PLAN.items():
        name = links[va]
        require(plan[1] in name, "symbol")
        row = base["compare"](node, *objects[name], va, plan)
        row.update(symbol=name, instructions=len(node.instructions(va)))
        for field in row["fields"]:
            addr = int(field["dest"], 16)
            if addr in PLAN or addr == LOOKUP:
                sym = field["symbol"].removeprefix(".text.")
                require(links.setdefault(addr, sym) == sym, "inconsistent direct edge")
        rows[va] = row
        mask = {i for f in row["fields"] for i in range(f["offset"], f["offset"]+4)}
        raw = bytes.fromhex(row["raw"])
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(raw)]
        twins = sorted(a for a in spans if all(i in mask or x == y
                       for i, (x, y) in enumerate(zip(node.code(a), raw, strict=True))))
        require(va in twins, "missing body")
        if va == READER:
            require(twins == [READER], "reader uniqueness")
        if va == COLLECT:
            require(twins == [COLLECT, 0x3DB9910, 0x3DD4EC0, 0x5B874A0], "collector family")
            require(base["place"](READER, bytes.fromhex(rows[READER]["raw"]),
                    [rows[READER]["fields"][0], dict(rows[READER]["fields"][1], dest=hex(twins[1]))])
                    != node.code(READER), "twin substitution")
        scans[hex(va)] = dict(examined=len(spans), matches=list(map(hex, twins)))
        print(hex(va), len(twins), "of", len(spans), "same-size single-start FDEs")
    return rows, dict(**bindings(node, objects, links), scans=scans,
                      thin_lookup=unmatched(node, LOOKUP, objects, links[LOOKUP], 560))


def unmatched(node, va, objects, symbol, size):
    obj, sec = objects[symbol]
    raw, target = sec.data(), node.code(va)
    require(len(raw) == size != len(target), "extent control")
    print(hex(va), symbol[:24], len(raw), "vs", len(target), "unmatched")
    return dict(fde=node.frame(va), symbol=symbol, raw=raw.hex(), target=target.hex(),
                fields=[r[:4] for r in relocs(obj, sec.name)])


def controls(node, build, rows):
    direct = functions(build / "direct")
    reader, sec = direct["reader"]
    require(sec.data().hex() == rows[READER]["raw"], "reader control")
    (_, _, _, _, _), (offset, kind, name, add, _) = relocs(reader, sec.name)
    require((offset, kind, add) == (272, 4, -4) and "spec_from_iter_nested" in name, "control edge")
    return unmatched(node, COLLECT, direct, name, 1234)


def boundaries(node):
    anchors = {}
    for start, expected in {
        READER: {0x2EF4062: "call 0x2eeae10", 0x2EF406C: "mov rcx, qword ptr [rax + 0x80]",
                 0x2EF40A8: "mov qword ptr [rsp], 0", 0x2EF40B0: "mov qword ptr [rsp + 8], 1",
                 0x2EF40B9: "mov qword ptr [rsp + 0x10], 0", 0x2EF415F: "call 0x2ee54f0"},
        COLLECT: {0x2EE5507: "cmp dword ptr [rsi], 2", 0x2EE553B: "lea rdx, [rax + 0x20]",
                  0x2EE554F: "call 0x2f07b70", 0x2EE555D: "mov ecx, dword ptr [rax + 0x10]",
                  0x2EE5564: "movups xmm0, xmmword ptr [rax]", 0x2EE55A1: "cmp rcx, 5",
                  0x2EE55AF: "mov ecx, 0x14", 0x2EE55B7: "mul rcx", 0x2EE55BA: "seto cl",
                  0x2EE55C0: "sets dl", 0x2EE569F: "add rbx, 0x14", 0x2EE5703: "call 0x2f07b70",
                  0x2EE5711: "mov ecx, dword ptr [rax + 0x10]", 0x2EE571B: "movups xmm0, xmmword ptr [rax]",
                  0x2EE577D: "call 0x2ef3770", 0x2EE5812: "call qword ptr [rip + 0x35f9c88]"},
        LOOKUP: {0x2EEAE1E: "je 0x2eeae66", 0x2EEAE20: "cmp rsi, 1",
                 0x2EEAE24: "jne 0x2eeae6d", 0x2EEAE5B: "je 0x2eeb0f0",
                 0x2EEAF1C: "movabs r11, 0x1400000000000000",
                 0x2EEB04C: "jb 0x2eeb106", 0x2EEB066: "jae 0x2eeb113",
                 0x2EEB0CA: "jne 0x2eeae61", 0x2EEB0D4: "je 0x2eeb12d",
                 0x2EEB0DD: "jae 0x2eeb025", 0x2EEB0F5: "jae 0x2eeb120",
                 0x2EEAE2E: "movdqu xmm1, xmmword ptr [rdx + 0xe8]", 0x2EEB0F7: "shl rdi, 8"},
    }.items():
        code = {i.address: i for i in node.instructions(start)}
        for a, op in expected.items():
            i = code[a]
            require(i.mnemonic + " " + i.op_str == op, hex(a))
            anchors[hex(a)] = [op, i.bytes.hex()]
    limit = ((1 << 63)-1)//20
    cases = {}
    for left in [0, 1, 3, 4, limit-1, limit, (1 << 64)//20, (1 << 64)-1]:
        capacity = max(4, min((1 << 64)-1, left+1))
        product = capacity * 20
        rejected = bool(product >> 64 or product & (1 << 63))
        require(rejected == (left >= limit), "allocation control")
        cases[left] = [capacity, rejected]
    return dict(anchors=anchors, remaining_after_first=cases)


def isolated(path):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("lookup")
    sec = elf.get_section(symbol["st_shndx"])
    require(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0 and
            symbol["st_size"] == sec["sh_size"] and sec.name == ".text.lookup", "lookup symbol")
    return elf, sec


def owner_lookup(node, build):
    # Read the entry index through IndexMap::get, isolated from the ThinLTO collector.
    elf, sec = isolated(build / "lookup.o")
    locs = {
        0x6461450: (0x43B901, 89, 9),
        0x6461468: (0x43B901, 1886, 29),
        0x6461420: (0x4336B3, 59, 35),
        0x6461408: (0x449CA9, 762, 26),
        0x6461438: (0x43B901, 88, 9),
    }
    add = ("panic_const_add_overflow", 9, 0x64DF520)
    bounds = ("panic_bounds_check", 9, 0x64DF620)
    plan = []
    for addr, call in zip(locs, (add, add, bounds, bounds, add), strict=True):
        plan.extend([(".data.rel.ro..Lanon.", 2, addr), call])
    row = base["compare"](node, elf, sec, LOOKUP, (810, "lookup", plan))
    require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"] and
            row["fde"]["lsda"] is None, "lookup CFI and no LSDA")
    slots = {a: v[0] for a, v in locs.items()}
    slots.update({0x64DF520: 0x1681DA0, 0x64DF620: 0x1680CBF})
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "lookup RELATIVE")
    refs = [s for _, k, _, _, s in relocs(elf, sec.name) if k == 2]
    locations = {}
    for sym, (addr, (path, line, column)) in zip(refs, locs.items(), strict=True):
        data = elf.get_section(sym["st_shndx"])
        (off, kind, _, addend, name), = relocs(elf, data.name)
        require((off, kind, sym["st_value"]) == (0, 1, 0), "location pointer")
        target = node.read(addr, 24, ".data.rel.ro")
        pointer, size, x, y = struct.unpack("<QQII", target)
        require((pointer, x, y) == (0, line, column) and data.data() == target, "Location")
        start = name["st_value"] + addend
        text = elf.get_section(name["st_shndx"]).data()[start:start + size]
        require(text == node.read(path, size, ".rodata"), "source path")
        locations[hex(addr)] = [hex(path), text.decode(), target.hex()]
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == 810]
    mask = {i for f in row["fields"] for i in range(f["offset"], f["offset"] + 4)}
    hits = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                   enumerate(zip(node.code(a), sec.data(), strict=True)))]
    require(hits == [LOOKUP] and len(mask) == 40, "lookup uniqueness")
    reader = {i.address: i for i in node.instructions(READER)}
    call = reader[0x2EF4062]
    require(call.mnemonic == "call" and call.op_str == hex(LOOKUP), "reader to lookup")
    row.update(symbol="lookup", locations=locations, slots=slots, examined=len(spans),
               matches=list(map(hex, hits)), instructions=len(node.instructions(LOOKUP)))
    print("lookup unique in", len(spans), "same-size FDEs, five Location records and paths agree")
    control = unmatched(node, LOOKUP, {"lookup": isolated(build / "array.o")}, "lookup", 794)
    return row, control


def census(build):
    node = q["Image"](q["NODE"])
    rows, links = graph(node, build / "rows")
    rows[LOOKUP], array = owner_lookup(node, build)
    negative = dict(array_hash=array, direct_copy=controls(node, build, rows))
    records, blob = [], bytearray()
    for va in ROOTS:
        row = rows.pop(va)
        row.update(start=va, end=int(row["end"], 16), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"))
        records.append(row)
        blob.extend(bytes.fromhex(row["raw"]))
    deps = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "rows.rs", HERE / "lookup.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=records, helpers=list(rows.values()),
               bindings=links, boundaries=boundaries(node), negative=negative,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"])
    for group in (records, list(rows.values())):
        print(len(group), "bodies", sum(r["raw_equal"] for r in group), "raw",
              sum(len(r.get("relocations", r.get("fields"))) for r in group), "fields",
              sum(r["placed_equal"] for r in group), "placed")
    print("Checked CFI, LSDA, allocation, direct copy, opcode and edge controls.")
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            dependency="vendored-crates" if va == LOOKUP else None,
                            source_kind=("IndexMap 2.10.0 get with hashbrown 0.15.2" if va == LOOKUP
                                         else "first-party clean-room rebuild"),
                            boundary_basis="Full #115 FDE, approved builders call path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
