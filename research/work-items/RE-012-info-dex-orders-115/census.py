"""RE-012 #3921. Compare the per-DEX order projection on node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.parent / "RE-012-info-borrow-lend-rows-115/census.py"))
base, q, relocs, resolve = (prior[k] for k in ("base", "q", "relocs", "resolve"))
sha, require = q["sha"], q["require"]
FREE, COPY, RESUME = (base[k] for k in ("FREE", "COPY", "RESUME"))

WINDOW_PREFIX = "node115-info-dex-orders-"
READ = 0x2C6F300
ROOTS = {READ: "Per-DEX open orders, spot tail for DEX zero, limit before descending sort",
         0x229AC90: "Take next open order from perpetual then spot markets under one limit",
         0x22B5310: "FlatMap next perpetual order over 288-byte markets with an owned key copy",
         0x22FACF0: "Drop Take over the chained perpetual and spot order iterators"}
compact = runpy.run_path(str(HERE.parent / "RE-012-info-compact-orders-115/census.py"))
PANIC, IT = compact["PANIC"], compact["IT"]
BOOK = ("L1Error", 4, 0x42320D0)
HOUSE = ("L1Error", 4, 0x44E0810)
UNWRAP = ("unwrap_failed", 9, 0x64DF6A0)
PLAN = [BOOK, HOUSE, ("LCPI", 2, 0x453B70), ("SpecFromIterNested", 4, 0x2351960),
        ("SpecFromIterNested", 4, 0x2379B70), ("insertion_sort_shift_left", 4, 0x26D3F40),
        ("rodata", 2, 0x7C95FA), ("data.rel.ro", 2, 0x6484140), ("data.rel.ro", 2, 0x6483E08), UNWRAP,
        ("rodata", 2, 0x7D3212), ("data.rel.ro", 2, 0x648C5F8), ("data.rel.ro", 2, 0x648B990), UNWRAP,
        ("driftsort_main", 9, 0x64E7EA8), ("drop_in_place", 4, 0x2CA0B40),
        PANIC, HOUSE, PANIC, BOOK, RESUME, PANIC]


def data(node, elf, refs):
    target = ELFFile(io.BytesIO(node.data))
    slots = {0x64DF6A0: 0x1680C30, 0x64DF4C0: 0x1680CAB, 0x64E7EA8: 0x4F41FF0, 0x64EFA28: 0x5CAD7B0,
             0x6484140: BOOK[2], 0x6484158: 0x46EF6D0, 0x648C5F8: HOUSE[2], 0x648C610: 0x46EF6D0,
             0x6483E08: 0x433BB6, 0x648B990: 0x434C18}
    dyn = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", target.get_section_by_name(".rela.dyn").data())
           if a in slots}
    require(dyn == {a: (8, v) for a, v in slots.items()}, "relative bindings")
    out = {}
    for i in (2, 6, 7, 8, 10, 11, 12):
        sym, addr = refs[i][4], PLAN[i][2]
        sec = elf.get_section(sym["st_shndx"])
        raw = sec.data()[sym["st_value"]:]
        if i in (2, 6, 10):
            size = 16 if i == 2 else 43
            raw = raw[:size]
            require(raw == node.read(addr, size, ".rodata"), "literal")
            out[hex(addr)] = raw.hex()
            continue
        require(raw == node.read(addr, len(raw), ".data.rel.ro"), "table bytes")
        fields = list(relocs(elf, sec.name))
        item = dict(raw=raw.hex(), fields=[r[:4] for r in fields])
        if i in (7, 11):
            drop, fmt = fields
            require(struct.unpack("<QQQQ", raw) == (0, 112, 16, 0) and
                    drop[:4] == (0, 1, refs[int(i == 11)][2], 0) and
                    fmt[:2] == (24, 1) and "Debug" in fmt[2] and fmt[3] == 0, "vtable")
        else:
            field, = fields
            require(field[:2] == (0, 1), "path reference")
            _, n, line, col = struct.unpack("<QQII", raw)
            pos = field[4]["st_value"] + field[3]
            name = elf.get_section(field[4]["st_shndx"]).data()[pos:pos+n]
            require(name == node.read(slots[addr], n, ".rodata") and
                    (line, col) == (29 if i == 8 else 11, 29), "panic location")
            item["path"] = name.decode()
        out[hex(addr)] = item
    edges = {}
    for src, sites in [(0x2B7C4B0, [0x2B7C55E]), (0x229AFE0, [0x229B0AA, 0x229B161])]:
        calls = {i.address: i.bytes.hex() for i in node.instructions(src)
                 if i.mnemonic == "call" and i.op_str == hex(READ)}
        require(list(calls) == sites, "reader xrefs")
        edges[hex(src)] = calls
    return dict(relative=dyn, data=out, callers=edges, imports=base["bindings"](node))


def exact_frame(node, elf, sec, va):
    """Check the full linked FDE for an iterator or its cleanup."""
    f = node.frame(va)
    raw = elf.get_section_by_name(".eh_frame").data()
    rel = [r[:4] for r in relocs(elf, ".eh_frame")]
    pc, = [o for o, k, n, a in rel if (k, n, a) == (2, sec.name, 0)]
    start = pc - 8
    cie = pc - 4 - struct.unpack_from("<I", raw, pc - 4)[0]
    require((cie+19, 2, "DW.ref.rust_eh_personality", 0) in rel and raw[cie+19:cie+23] == bytes(4),
            "personality reference")
    placed = raw[cie:cie+19] + struct.pack("<i", 0x64EFA28-f["cie"]-19) + raw[cie+23:cie+32]
    require(placed == node.read(f["cie"], 32, ".eh_frame"), "CIE")
    name = sec.name.replace(".text.", ".gcc_except_table.")
    lsda = elf.get_section_by_name(name).data()
    require((pc+9, 2, name, 0) in rel and elf.get_section_by_name(".rela"+name) is None
            and lsda == node.read(f["lsda"], len(lsda), ".gcc_except_table"), "complete LSDA")
    src = raw[start:start+4+struct.unpack_from("<I", raw, start)[0]]
    require(src[8:12] == src[17:21] == bytes(4), "PC32 fields")
    linked = bytearray(src)
    addr = f["fde"]
    struct.pack_into("<Ii", linked, 4, addr + 4 - f["cie"], va - addr - 8)
    struct.pack_into("<i", linked, 17, f["lsda"] - addr - 17)
    require(linked == node.read(addr, len(linked), ".eh_frame"), "complete FDE")
    return dict(cie=raw[cie:cie+32].hex(), linked_cie=placed.hex(), lsda=lsda.hex(),
                source_fde=src.hex(), linked_fde=linked.hex())


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")
    e, s = resolve(obj, "single")
    refs = list(relocs(e, s.name))
    row = base["compare"](node, e, s, READ, (1216, "single", PLAN))
    require(refs[0][2] == refs[19][2] != refs[1][2] == refs[17][2] and
            refs[7][2] != refs[11][2], "distinct drop paths")
    row["exceptions"] = compact["exceptions"](node, e, s, READ)
    route = data(node, e, refs)
    helpers, gaps = [], {}

    def gap(owner, ref, va):
        elf, sec = resolve(obj, ref[2], owner)
        fields = list(relocs(elf, sec.name))
        require(len(sec.data()) != len(node.code(va)), "gap length")
        gaps[hex(va)] = dict(frame=node.frame(va), source=sec.data().hex(), target=node.code(va).hex(),
                             fields=[r[:4] for r in fields])
        print(hex(va), len(sec.data()), "vs", len(node.code(va)), "unmatched")
        return elf, fields

    for idx in [0, 1, 3, 14]:
        gap(e, refs[idx], 0x4F41FF0 if idx == 14 else PLAN[idx][2])
    chain, calls = gap(e, refs[4], 0x2379B70)
    child = ("Order", 4, 0x230AF10)

    def check(owner, ref, addr, length, plan):
        elf, sec = resolve(obj, ref[2], owner)
        helpers.append(base["compare"](node, elf, sec, addr, (length, ref[2], plan)))
        return elf, list(relocs(elf, sec.name))

    check(e, refs[15], 0x2CA0B40, 194, [child, FREE, child, FREE, RESUME, PANIC])
    check(e, refs[5], 0x26D3F40, 510, [COPY])
    hint = next(r for r in calls if "size_hint" in r[2])
    elf, sec = resolve(obj, hint[2], chain)
    va = 0x229B270
    require(elf.get_section_by_name(".rela"+sec.name) is None and sec.data() == node.code(va), "raw hint")
    helpers.append(dict(section=sec.name, fde=node.frame(va), raw=sec.data().hex(),
                        unwind=base["unwind"](node, elf, sec, va)))
    step, = {r[2] for r in calls if "4next17" in r[2]}
    route["next_calls"] = [i.address for i in node.instructions(0x2379B70)
                           if i.mnemonic == "call" and i.op_str == "0x229ac90"]
    require(route["next_calls"] == [0x2379B8C, 0x2379CC3] and
            sum(r[2] == step for r in calls) == 2, "next xrefs")
    spot = ("spot_orders", 4, 0x23D3800)
    perp = ("4perp17", 4, 0x23D3510)
    inner = ("FlatMap", 4, 0x22B5310)
    it, steps = check(chain, next(r for r in calls if r[2] == step), 0x229AC90, 842,
                      [inner, IT, IT, COPY, IT, spot, IT, spot, COPY, IT, COPY, COPY, IT, PANIC] + [RESUME]*3)
    outer = helpers.pop()
    outer["exceptions"] = exact_frame(node, it, resolve(obj, step, chain)[1], 0x229AC90)
    flat, markets = check(it, steps[0], inner[2], 538, [IT, perp, IT, perp, COPY, IT, COPY] + [RESUME]*3)
    first = helpers.pop()
    first["exceptions"] = exact_frame(node, flat, resolve(obj, steps[0][2], it)[1], inner[2])
    require(steps[5][2] == steps[7][2] != markets[1][2] == markets[3][2], "projection edges")
    gap(it, steps[5], spot[2])
    gap(flat, markets[1], perp[2])
    take = next(r for r in calls if "drop_in_place" in r[2] and "Take" in r[2])
    opt = ("Option", 4, 0x230C680)
    owner, drops = check(chain, take, 0x22FACF0, 206, [IT]*5+[PANIC, IT, opt, RESUME, PANIC, PANIC])
    cleanup = helpers.pop()
    cleanup["exceptions"] = exact_frame(node, owner, resolve(obj, take[2], chain)[1], 0x22FACF0)
    links = [i.address for i in node.instructions(0x2379B70)
             if i.mnemonic == "call" and i.op_str == "0x22facf0"]
    require(links == [0x2379BB4, 0x2379D2D, 0x2379D81, 0x2379DA8] and
            sum(r[2] == take[2] for r in calls) == 4, "chained drop xrefs")
    route["cleanup_calls"] = links
    check(owner, drops[7], opt[2], 98, [IT, IT, IT, RESUME, PANIC])

    body = s.data()
    controls = {}
    for mode in ["cap", "index"]:
        elf, alt = resolve(prior["objects"](build / mode), "single")
        fields = list(relocs(elf, alt.name))
        require(len(alt.data()) == len(body), "control extent")
        skip = {r[0] + j for r in fields for j in range(4)}
        diff = [i for i, (a, b) in enumerate(zip(alt.data(), node.code(READ), strict=True))
                if i not in skip and a != b]
        require(len(diff) == (1 if mode == "cap" else 320), "control drift")
        controls[mode] = dict(raw=alt.data().hex(), fields=[r[:4] for r in fields], non_field_diff=diff)
        print(mode, len(diff), "non-field differences")
    bodies = b""
    for va, entry, name in [(READ, row, "single"), (0x229AC90, outer, step),
                            (0x22B5310, first, steps[0][2]), (0x22FACF0, cleanup, take[2])]:
        body = bytes.fromhex(entry["raw"])
        mask = {r["offset"] + j for r in entry["fields"] for j in range(4)}
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(body)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                          enumerate(zip(node.code(a), body, strict=True)))]
        require(matches == [va], "unique reader")
        print("single-start same-size FDEs", len(matches), "/", len(spans))
        for i in range(len(body)):
            if i not in mask:
                bad = bytearray(body)
                bad[i] ^= 1
                require(base["place"](va, bad, entry["fields"]) != node.code(va), "mutation")
        entry.update(start=va, end=va+len(body), label=ROOTS[va], symbol=name, source_offset=len(bodies),
                   source_body_sha256=entry.pop("raw_sha256"), relocations=entry.pop("fields"),
                   examined=len(spans), matches=list(map(hex, matches)))
        bodies += body
    lock = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [lock / "Cargo.toml", lock / "Cargo.lock", HERE / "rows.rs", HERE / "clearinghouses.rs", HERE / "perp_dex.rs",
             HERE.parent / "RE-007-node115-dex-registry-limits/probe/support/src/lib.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs", Path(prior["__file__"]), Path(base["__file__"]), Path(compact["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=[row, outer, first, cleanup], route=route, controls=controls,
               gaps=gaps, uncredited_helpers=helpers,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bodies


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
                            source_kind="Independent Rust per-DEX open orders",
                            boundary_basis="Full #115 FDE, per-DEX query chain, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"]) if row["relocations"] else None))
    windows[3]["dependency"] = "rust-core"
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
