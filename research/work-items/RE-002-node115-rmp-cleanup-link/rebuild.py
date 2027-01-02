"""Link MessagePack error cleanup and replay the any_inner locality rule."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-002-node115-rmp-inner-fields"
F = runpy.run_path(str(PRIOR / "rebuild.py"))
G, S = F["G"], F["S"]
read, digest, require, fields = (G[k] for k in ("read", "digest", "require", "fields"))
encode, compare = F["encode"], F["compare"]


def displacement(place, destination):
    return struct.pack("<i", destination - place - 4)


def link(body, start, offsets):
    out = bytearray(body)
    for off, dest in offsets.items():
        require(out[off:off+4] == bytes(4), "unlinked field")
        out[off:off+4] = displacement(start + off, dest)
    return bytes(out)


def symbol(p, needle):
    (obj, sym), = [pair for name, pair in p.symbols.items() if needle in name]
    _, _, hits = p.function(obj, sym)
    body = obj.get_section(sym["st_shndx"]).data()
    require(sym["st_value"] == 0 and sym["st_size"] == len(body), "complete section")
    return obj, sym, body, sorted(hits)


def rebuild_helpers(p, expanded):
    # Fully link std::io::Error copies before the proximity comparison.
    obj, sym, raw, candidates = symbol(p, "ptr42drop_in_place$LT$std..io..error..Error$GT$")
    io_raw = raw
    imports = {}
    for off, kind, add, target in fields(obj, sym):
        require((kind, target.name) in ((9, "_rjem_sdallocx"), (4, "_Unwind_Resume"))
                and add == -4, "IO imports")
        imports[off] = p.imports[target.name]
    io, io_code = {}, bytearray()
    for va in candidates:
        body = link(raw, va, imports)
        require(p.frames[va] == va + len(body) and body == read(p.text, va, len(body)),
                "complete IO destructor")
        for off, dest in imports.items():
            require(link(raw, va, {**imports, off: dest+8}) != body, "shifted IO import")
        io[va] = dict(sha256=digest(body), offset=len(io_code), length=len(body),
                      source_sha256=digest(raw), imports=imports)
        io_code.extend(body)
    require(len(io) == (34 if expanded else 77) and len(imports) == 5, "IO witnesses")

    obj, sym, raw, sites = symbol(p, "ptr45drop_in_place$LT$rmp_serde..decode..Error$GT$")
    refs = fields(obj, sym)
    require(len(sites) == (8 if expanded else 7) and len(raw) == 56 and
            [(off, kind, a) for off, kind, a, _ in refs] == [(12, 2, -4), (30, 4, -4), (51, 9, -4)],
            "error destructor fields")
    table, callee, alloc = [f[3] for f in refs]
    require(obj.get_section(callee["st_shndx"]).data() ==
            io_raw
            and alloc.name == "_rjem_sdallocx", "local destructor and allocator")
    # In R_X86_64_PC32 the table position is part of the addend.
    entries = fields(obj, table)
    require(obj.get_section(table["st_shndx"]).data() == bytes(28) and len(entries) == 7,
            "source table")
    jumps = []
    for i, (off, kind, addend, ref) in enumerate(entries):
        require(off == 4*i and kind == 2 and ref["st_shndx"] == sym["st_shndx"]
                and 0 <= addend-off < len(raw), "case")
        jumps.append(addend-off)

    # Search every aligned word in .rodata. A table is identified by all
    # seven relative offsets, without reading a reference in its function.
    by_first = {va + jumps[0]: va for va in sites}
    options = defaultdict(list)
    for i in range((-p.base) % 4, len(p.ro)-27, 4):
        addr = p.base + i
        va = by_first.get(addr + struct.unpack_from("<i", p.ro, i)[0])
        if va is not None:
            words = struct.pack("<7i", *(va + n - addr for n in jumps))
            if p.ro[i:i+28] == words:
                options[va].append((addr, words))
    code, tables, records = bytearray(), bytearray(), []
    for va in sites:
        (dest, words), = options[va]
        nearest = sorted(io, key=lambda a: abs(a-va))
        require(abs(nearest[0]-va) < abs(nearest[1]-va), "unambiguous IO witness")
        positions = {12: dest, 30: nearest[0], 51: p.imports[alloc.name]}
        body = link(raw, va, positions)
        target = read(p.text, va, len(body))
        require(p.frames[va] == va + len(body) and target == body, "unmasked error helper")
        for off, address in positions.items():
            require(link(raw, va, {**positions, off: address+8}) != target, "shifted helper")
        for other in nearest[1:]:
            require(link(raw, va, {**positions, 30: other}) != target, "wrong IO copy")
        for i in range(len(body)):
            require(body[:i] + bytes((body[i] ^ 1,)) + body[i+1:] != target, "helper bit flip")
        records.append(dict(id=f"node115-rmp-error-{va:x}", start=va, length=len(body),
                            dependency="vendored-crates", symbol=sym.name, offset=len(code),
                            table_offset=len(tables), cases=jumps, destinations=positions,
                            source_sha256=digest(raw), sha256=digest(body),
                            before=sum(x == y for x, y in zip(target, raw))))
        code.extend(body)
        tables.extend(words)
    return records, bytes(code), bytes(tables), io, bytes(io_code)


def replay(deps, original):
    raw = (PRIOR / "comparison.json").read_bytes()
    placed = (PRIOR / "placed.bin").read_bytes()
    require(digest(raw) == "b66d4be6d127fee92ea548d34ea8cf6d61dc62c6eebf01f1faf3073d5c1b18e5"
            and digest(placed) == "c6721d9244c81cefd4192c8df8e3bcd12560e87b36b68affa0cf75a1495dd5b6",
            "previous dispatcher comparison")
    prev = json.loads(raw)
    require(prev["target_sha256"] == S["TARGET"], "previous target")
    p = S["Placement"](deps)
    p.ordered = sorted(p.frames)
    p.decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    paths = list(sorted(deps.glob("*hl_node115_rmp_anyinner_lib*-cgu.0.rcgu.o.rcgu.o")))
    require(len(paths) == 1, "one probe object")
    p.symbols, _ = G["T"]["objects"](paths)
    helpers, code, tables, io, io_code = rebuild_helpers(p, True)
    original_objects = list(sorted(original.glob("*hl_node115_rmp_anyinner_lib*-cgu.00.rcgu.o.rcgu.o")))
    require(len(original_objects) == 1, "one unmodified unit 00")
    p.symbols, _ = G["T"]["objects"](original_objects)
    initial, more, switches, io_by_value, extra_io = rebuild_helpers(p, False)
    require(not io.keys() & io_by_value.keys(), "distinct IO copies")
    for record in initial:
        record["offset"] += len(code)
        record["table_offset"] += len(tables)
    for record in io_by_value.values():
        record["offset"] += len(io_code)
    io_code += extra_io
    helpers.extend(initial)
    code += more
    tables += switches

    # Use only the original compiler's seven matches, plus the eight new
    # matches. Withhold all dispatchers before finding the nearest reference.
    old, = {tuple(x) for x in prev["cleanup"].values()}
    require(set(old) == {r["start"] for r in initial}, "old compiler candidates")
    destinations = {r["start"] for r in helpers}
    p.rows = {r["start"]: r for r in prev["records"]}
    for uid in prev["skipped"]:
        va = int(uid.split("-")[-1], 16)
        p.rows[va] = {"end": p.frames[va]}
    require(len(destinations) == 15 and len(p.rows) == 867 and
            all(p.frames[v] == r["end"] for v, r in p.rows.items()), "caller extents")
    _, direct, _ = S["external_refs"](p.text, p.rows, destinations)
    witnesses = [(s, v) for v in destinations for s in direct[v]]
    cache, predicted = {}, {}
    for va in p.rows:
        ordered = sorted((abs(s-va), v, s) for s, v in witnesses)
        predicted[va] = next((v, s) for _, v, s in ordered if F["local_reference"](p, cache, v, s))

    counts, targets, revised = Counter(), Counter(), []
    out = bytearray()
    for index, r in enumerate(prev["records"]):
        va, n, pos = r["start"], r["end"]-r["start"], r["source_offset"]
        body = placed[pos:pos+n]
        require(digest(body) == r["source_body_sha256"], "previous placement")
        target = read(p.text, va, n)
        expected, site = predicted[va]
        old_result = compare(body, target, r["relocations"])
        require(old_result["relocation_qualified"] and old_result["raw_equal_bytes"] == r["after"],
                "previous whole-body counts")
        proposals = []
        assignments = {}
        for trial in r["trials"]:
            if trial["role"] != "cleanup":
                continue
            off = trial["offset"]
            field = displacement(va+off, expected)
            require(field == target[off:off+4] and field != displacement(va+off, expected+8),
                    "outside prediction or shifted control")
            require(all(displacement(va+off, v) != field for v in destinations if v != expected),
                    "alternative target")
            targets[hex(expected)] += 1
            if trial["accepted"]:
                require(field == body[off:off+4], "unchanged earlier prediction")
                counts["retained"] += 1
            else:
                require(field.hex() != trial["proposed"] and
                        dict(offset=off, type=4, addend=-4, width=4) in r["relocations"],
                        "earlier rejected call")
                assignments[off] = expected
                proposals.append(dict(offset=off, destination=expected, witness=site,
                                      rejected=trial["proposed"], linked=field.hex()))
        if not assignments:
            continue
        linked = link(body, va, assignments)
        pending = [f for f in r["relocations"] if f["offset"] not in assignments]
        result = compare(linked, target, pending)
        require(result["relocation_qualified"] and result["raw_equal_bytes"] > r["after"]
                and len(pending)+len(assignments) == len(r["relocations"]) and pending,
                "strict improvement with remaining fields")
        for off in assignments:
            corrupted = linked[:off] + bytes((linked[off] ^ 1,)) + linked[off+1:]
            require(not compare(corrupted, target, pending)["relocation_qualified"], "bit flip")
        revised.append(dict(id=r["id"], start=va, end=va+n, previous_index=index, source_offset=len(out),
                            before=r["after"], after=result["raw_equal_bytes"], placements=proposals,
                            previous_sha256=digest(body), source_body_sha256=digest(linked),
                            target_sha256=digest(target), relocations=pending))
        counts.update(bytes=n, before=r["after"], after=result["raw_equal_bytes"],
                      new_fields=len(assignments), remaining=len(pending))
        out.extend(linked)

    require(len(revised) == 252 and counts["retained"] == 910 and counts["new_fields"] == 440,
            "all cleanup calls")
    print("Complete helpers", len(helpers), len(code), "table bytes", len(tables), "IO copies", len(io) + len(io_by_value))
    print("Partial dispatchers", len(revised), dict(counts))
    print("All cleanup destinations", sorted(targets.items()))
    whole = dict(target_sha256=S["TARGET"], records=helpers, io_witnesses=io, io_by_value=io_by_value,
                 shifted_helpers=3*len(helpers), wrong_io_copies=(len(io)-1)*(len(helpers)-len(initial))
                 + (len(io_by_value)-1)*len(initial))
    partial = dict(target_sha256=S["TARGET"], prior_report_sha256=digest(raw),
                   records=revised, counts=counts, targets=targets, excluded=len(p.rows),
                   candidates=sorted(destinations), alternative_checks=14*sum(targets.values()))
    return {"io-code.bin": io_code, "linked-code.bin": code, "linked-tables.bin": tables, "linked-comparison.json": encode(whole),
            "partial-code.bin": bytes(out), "partial-comparison.json": encode(partial)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    parser.add_argument("original", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in replay(args.deps, args.original).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(digest(data), name)
