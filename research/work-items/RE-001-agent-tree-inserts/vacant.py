"""Static #115 pending insertion, including two linked copies of finish_grow."""
import argparse
import json
from pathlib import Path

import verify as trees
from byte_progress import compare, digest, require

m = trees.m
ENTRY, BUCKET, FINISH = 0x3ec7f10, 0x43bbe90, 0x43bd550
SITES = {
    ENTRY: [(65, 0x647a940), (128, 0x647aa90), (218, 0x64e63d0), (283, 0x647a958),
            (652, 0x647aa78), (731, FINISH), (831, 0x64e63c8), (877, FINISH),
            (920, 0x647a940), (936, 0x64df520), (945, 0x647aa60), (951, 0x64df848),
            (960, 0x647aa00), (978, 0x64df498), (991, 0x392ffe0), (999, 0x64df4c0),
            (1012, 0x392ffe0), (1020, m.PLT), (1026, 0x64df4c0)],
    BUCKET: trees.GROW_SITES[0x43bc600], FINISH: trees.GROW_SITES[FINISH],
}
SLOTS = {**trees.GOT, 0x64df848: 0x1681e40, 0x64e63d0: 0x3ee2470, 0x64e63c8: BUCKET, 0x64df4c0: 0x1680cab}
TAGS = {**trees.TAGS, 0x64df848: "panic_const_sub_overflow", 0x64e63d0: "14reserve_rehash17", 0x64e63c8: "8grow_one17",
        0x64df4c0: "panic_in_cleanup"}


def frame(img, start):
    f = img.extent(start, 1030)
    cie = bytes.fromhex(f["cie_hex"])
    slot = m.dest(cie, f["cie"], 19) - 4
    f["personality"] = img.relative[slot]
    table = img.read(f["lsda"], 44)
    require(table[:5] == bytes.fromhex("ff9b290123"), "entry LSDA")
    f["lsda_hex"] = table.hex()
    return f


def analyse(node, path, *, rehash=False, range_caller=None):
    prior, _ = trees.analyse(node, path, growth=True, range_caller=range_caller)
    img = m.Image(path)
    syms = img.elf.get_section_by_name(".symtab")
    funcs = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    rels = {r["r_offset"]: r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()}
    linked = {f["start"]: f["linked"] for f in prior["functions"]}
    slots = {r["target"]: r["linked"] for f in prior["functions"] for r in f["fields"] if r["type"] == 9}
    caller, = [f for f in funcs if "8maintain17" in f.name]
    base = caller["st_value"]
    size, site = (m.SIZE, 0x335) if range_caller is None or prior["text_sha256"] == trees.SCHEDULE else (1652, 0x315)
    if prior["text_sha256"] in (trees.DEFER, trees.IMPLICIT):
        size, site = m.SIZE, 0x330
    require(caller["st_size"] == size, "caller extent")
    ins, = [(o, y) for o, y, op in m.references(img.read(base, size), base)
            if op == "call" and "13insert_unique17" in syms.get_symbol(rels[base+o]["r_info_sym"]).name]
    require(m.dest(node.read(m.START, m.SIZE), m.START, 0x330) == ENTRY, "target caller")
    linked[ENTRY] = ins[1]
    require(ins[0] == site, "linked caller")
    if range_caller is not None:
        require(ins[1] == range_caller[ENTRY], "range entry")
    records = []
    twin = None
    for x, n, tag in [(ENTRY, 1030, "13insert_unique17"), (BUCKET, 100, "8grow_one17"),
                      (FINISH, 233, "11finish_grow17")]:
        y = twin if x == FINISH else linked[x]
        fn, = [f for f in funcs if f["st_value"] == y and tag in f.name]
        require(fn["st_size"] == n, "helper extent")
        if x == ENTRY:
            t, p = frame(node, x), frame(img, y)
            personality, = [f for f in funcs if f.name == "rust_eh_personality"]
            require(t["personality"] == 0x5cad7b0 and p["personality"] == personality["st_value"],
                    "personality")
            u, w = (bytes.fromhex(r["cie_hex"]) for r in (t, p))
            require(u[:19]+u[23:] == w[:19]+w[23:] and t["lsda_hex"] == p["lsda_hex"], "CIE/LSDA")
            u, w = (bytes.fromhex(r["fde_hex"]) for r in (t, p))
            require(u[12:17] == w[12:17] and u[21:] + bytes(4) == w[21:], "entry CFI")
        else:
            t, left = trees.unwind(node, x, n, 0, None)
            p, right = trees.unwind(img, y, n, 0, None)
            require(left == right, "plain frame")
        a, b = node.read(x, n), img.read(y, n)
        tr, sr = m.references(a, x), m.references(b, y)
        require([(o, va) for o, va, _ in tr] == SITES[x], "node fields")
        require(sorted(k-y for k in rels if y <= k < y+n) == [o for o, _, _ in tr], "relocations")
        fields = []
        for (i, u, op), (j, w, verb) in zip(tr, sr, strict=True):
            require(i == j and op == verb, "operand")
            r = rels[y+i]
            sym = syms.get_symbol(r["r_info_sym"])
            kind, add = r["r_info_type"], r["r_addend"]
            row = dict(offset=i, width=4, type=kind, addend=add, target=u, linked=w,
                       symbol=sym.name, symbol_va=sym["st_value"])
            if u in m.family.LOC:
                require(kind == 2 and sym["st_value"] + add + 4 == w, "PC32")
                row.update(node_location=m.family.location(node, u, u, True),
                           probe_location=m.family.location(img, w, u, False))
            elif u in SLOTS:
                require(kind == 9 and add == -4 and TAGS[u] in sym.name, "GOT")
                require(slots.setdefault(u, w) == w and node.relative[u] == SLOTS[u]
                        and img.relative[w] == sym["st_value"], "GOT slot")
                require(linked.setdefault(SLOTS[u], img.relative[w]) == img.relative[w], "helper")
                row.update(node_helper=SLOTS[u], probe_helper=img.relative[w], size=sym["st_size"])
            else:
                require(kind == 4 and add == -4, "direct call")
                if u == m.PLT:
                    require(sym.name == "_Unwind_Resume", "resume")
                    m.primary.resume(node, u)
                    m.primary.resume(img, w)
                else:
                    require(w == sym["st_value"], "symbol destination")
                    if u == FINISH and x == ENTRY:
                        twin = w if twin is None else twin
                        require(w == twin and w != linked[FINISH], "distinct finish_grow")
                    else:
                        require(linked.setdefault(u, w) == w, "repeated call")
                    if u == 0x392ffe0:
                        require("4drop17" in sym.name and sym["st_size"] == 849, "cleanup")
            fields.append(row)
        records.append(dict(start=x, linked=y, symbol=fn.name, target_frame=t, source_frame=p,
                            fields=fields, target_sha256=digest(a), compiled_hex=b.hex(),
                            comparison=compare(b, a, fields), rejected=trees.controls(a, b, x, y, fields)))
    require(len(set(linked.values())) == len(linked) and twin not in linked.values(), "function alias")
    gaps = []
    for addr, size, compiled_size in ((0x3ee2470, 1953, 1953 if rehash else 1954), (0x392ffe0, 849, 849)):
        start = linked[addr]
        for image, va, n in ((node, addr, size), (img, start, compiled_size)):
            f, = [f for f in image.fdes if f["start"] == va]
            require(f["end"] == va+n, "unmatched child extent")
        source = img.read(start, compiled_size)
        target = node.read(addr, size)
        gap = dict(start=addr, linked=start, target_size=size, compiled_size=compiled_size,
                   target_sha256=digest(target), compiled_sha256=digest(source))
        if size == compiled_size:
            gap["raw"] = compare(source, target, [])["raw_equal_bytes"]
        gaps.append(gap)
    result = dict(unmatched=gaps, target_sha256=trees.SHA, text_sha256=prior["text_sha256"], caller=base,
                primary_finish=linked[FINISH], rows=records,
                previous=[(f["start"], f["linked"], f["source_sha256"]) for f in prior["functions"]])

    if rehash:
        if range_caller is not None:
            result["range_records"] = prior["functions"] + records
        result["metrics"] = [r["comparison"] for r in prior["functions"] + records[:2]]
    return result


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("directory", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    node = m.Image(m.ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "target")
    a, b = [analyse(node, args.directory / name / "release/pending_prune") for name in ("first", "second")]
    require(a == b, "build drift")
    print("node #115", trees.SHA)
    print("two builds", a["text_sha256"], len(a["previous"]), "prior bodies rechecked")
    for row in a["rows"]:
        cmp = row["comparison"]
        print(hex(row["start"]), hex(row["linked"]), cmp["bytes"], "bytes", cmp["raw_equal_bytes"],
              "raw", cmp["equal_non_relocation_bytes"], "outside", len(row["fields"]), "fields",
              row["rejected"], "rejected")
    print("first finish_grow", hex(a["primary_finish"]), "count target once")
    for gap in a["unmatched"]:
        print(hex(gap["start"]), gap["target_size"], "target", gap["compiled_size"], "linked",
              gap.get("raw", "unaligned"), "raw")
    data = (json.dumps(a, indent=2)+"\n").encode()
    out = trees.HERE / "vacant.json"
    if args.write:
        out.write_bytes(data)
    require(out.read_bytes() == data, "record drift")


if __name__ == "__main__":
    main()
