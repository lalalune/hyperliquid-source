"""RE-001 #3914. Five IndexMap retention paths from the two agent sweeps."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load(name, packet, source):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


parent = load("filter_census", "RE-001-agent-filter-3da7d60", "census.py")
from byte_progress import compare, digest, require

Image, dest = parent.Image, parent.dest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ZERO, REHASH = 0x64df750, 0x64ea660
ADD, SUB, ASSERT = 0x64df520, 0x64df848, 0x64df730
SLOTS = {ADD: (0x1681da0, "panic_const_add_overflow"), SUB: (0x1681e40, "panic_const_sub_overflow"),
         ASSERT: (0x1680e60, "5panic"), REHASH: (0x3edbd80, "14reserve_rehash17")}
MESSAGE = b"assertion failed: indices.capacity() - indices.len() >= entries.len()"
LOC = {0x647aa78: (2314, 9), 0x647a958: (89, 9), 0x647a940: (88, 9), 0x647a898: (84, 5),
       0x647aa90: (1606, 18), 0x647aa60: (2312, 9), 0x647aa00: (2444, 22), 0x647a9b8: (2505, 9)}
COMMON = {
    0x21: None, 0x5f: ZERO, 0xb7: REHASH, 0x269: 0x647aa78, 0x26f: ADD, 0x285: 0x647a958,
    0x28b: ADD, 0x292: 0x647a940, 0x298: ADD, 0x29f: 0x7be6a4, 0x2a6: 0x647a898,
    0x2b1: ASSERT, 0x2b8: 0x647aa90, 0x2be: ADD, 0x2c5: 0x647aa60, 0x2cb: SUB,
    0x2d2: 0x647aa00, 0x2d8: ADD, 0x2df: 0x647a9b8, 0x2e5: ADD,
}



def location(img, ptr, key, node):
    size, line, col = struct.unpack("<QII", img.read(ptr + 8, 16))
    require(size <= 512 and (line, col) == LOC[key], "panic coordinates")
    path = "hashbrown-0.15.2/src/raw/mod.rs"
    if key == 0x647a898:
        path = ("indexmap" if node else "indexmap-2.7.1") + "/src/map/core.rs"
    suffix = ("/z_vendor/" if node else "/vendor/") + path
    require(img.read(img.relative[ptr], size).endswith(suffix.encode()), "panic source")
    return [suffix, line, col]


# Caller, inner retain_mut, inner size, role. The short wrapper captures the floor.
PATHS = {
    0x3ed2e10: (0x3be86a7, 0x3d96e50, 1040, "pending"),
    0x3ed3100: (0x3be8064, 0x3d97260, 366, "named"),
    0x3ed33f0: (0x3be8475, 0x3d97890, 502, "nonce"),
    0x3ed36d0: (0x3be8018, 0x3d97a90, 1265, "primary"),
    0x3ed39c0: (0x3be80d0, 0x3d973d0, 631, "links"),
}
INNER = {
    0x3d96e50: {227: 0x35c0cf0, 303: 0x39139b0, 391: 0x3d3a760, 447: 0x392ffe0,
                684: 0x35c0cf0, 751: 0x39139b0, 842: 0x3d3a760, 863: 0x392ffe0, 930: parent.FREE,
                972: parent.MOVE, 992: parent.RESUME, 1028: parent.FREE, 1036: parent.RESUME},
    0x3d97260: parent.SITES[parent.PARENT],
    0x3d97890: {0xd1: parent.FREE, 0xe5: parent.FREE},
    0x3d97a90: {0x9c: parent.LOOKUP, 0x131: parent.CMP, 0x214: parent.INSERT, 0x2ab: parent.INSERT,
                0x2fb: parent.LOOKUP, 0x3da: parent.CMP, 0x4d6: parent.MOVE, 0x4ed: parent.RESUME},
    0x3d973d0: {0x74: parent.LOOKUP, 0xd3: parent.CMP, 0x183: parent.CMP, 0x24e: 0x3900b00},
}
NAMES = {**parent.NAMES, 0x35c0cf0: "11lower_bound17", 0x39139b0: "ExtractIfInner",
         0x392ffe0: "4drop17", 0x3900b00: "6insert17"}


def frame(img, va, size):
    if size not in (1040, 366, 1265):
        return parent.plain_frame(img, va, size)
    f = img.extent(va, size)
    length = 48 if size == 1040 else 17
    lsda = img.read(f["lsda"], 4+length)
    require(lsda[:4] == bytes([255, 255, 1, length]), "LSDA")
    f["lsda_hex"] = lsda.hex()
    return f


def inner(node, probe, fn, start, rels, syms, edges):
    size, base = fn["st_size"], fn["st_value"]
    t, p = frame(node, start, size), frame(probe, base, size)
    require(t.get("lsda_hex") == p.get("lsda_hex"), "LSDA drift")
    a, b = node.read(start, size), probe.read(base, size)
    rows = []
    for r in rels:
        o = r["r_offset"] - base
        if not 0 <= o < size:
            continue
        x, y = INNER[start][o], dest(b, base, o)
        sym = syms.get_symbol(r["r_info_sym"])
        kind = 9 if x in (parent.FREE, parent.CMP, parent.MOVE) else 4
        require(r["r_info_type"] == kind and r["r_addend"] == -4 and
                dest(a, start, o) == x and NAMES[x] in sym.name, "inner edge")
        require(edges.setdefault(x, y) == y, "inconsistent inner endpoint")
        if x in parent.IMPORTS:
            for img, slot in ((node, x), (probe, y)):
                parent.imported(img, slot, NAMES[x])
        elif x == parent.RESUME:
            parent.primary.resume(node, x)
            parent.primary.resume(probe, y)
        elif x == parent.FREE:
            require(node.relative[x] == parent.SLOTS[x] and probe.relative[y] == sym["st_value"], "free")
        else:
            require(b[o-1] == a[o-1] == 0xe8 and sym["st_value"] == y, "inner call")
            f, = [f for f in node.fdes if f["start"] == x]
            require(f["end"] - x == sym["st_size"], "inner helper extent")
        rows.append(dict(offset=o, width=4, type=kind, addend=-4, symbol=sym.name,
                         target_va=x, compiled_va=y))
    require([f["offset"] for f in rows] == list(INNER[start]), "inner relocation coverage")
    result = compare(b, a, rows)
    require(result["relocation_qualified"], "inner drift")
    return dict(start=start, symbol=fn.name, source_fde=p, target_fde=t, comparison=result,
                relocations=rows, compiled_hex=b.hex(), target_body_sha256=digest(a))


def layout(start):
    short = start == 0x3ed33f0
    loop = PATHS[start][1]
    sites = {(off - (11 if off <= 0xb7 else 16) if short else off): (val or loop)
             for off, val in COMMON.items()}
    if start == 0x3ed39c0:
        sites = {(0xbb if x == 0xb7 else x): value for x, value in sites.items()}
    return (729 if short else 745), loop, sites


def check(source, target, base, fields, start):
    size, loop, sites = layout(start)
    require(len(source) == len(target) == size, "extent")
    require([r["offset"] for r in fields] == list(sites), "field inventory")
    for row in fields:
        off = row["offset"]
        key = sites[off]
        kind, op = 9, "ff15"
        if key == loop:
            kind, op = 4, "e8"
        elif key == REHASH:
            op = "4c8b2d"
        elif key in LOC or key == 0x7be6a4:
            kind, op = 2, "488d15" if key == 0x647a898 else "488d3d"
        require((row["type"], row["width"]) == (kind, 4), "field type")
        if kind == 2:
            require(row["symbol_base"] + row["addend"] + 4 == row["compiled_va"], "section offset")
        else:
            require(row["addend"] == -4, "addend")
        require(row["target_va"] == key, "unexpected target")
        for body, addr, end in ((source, base, row["compiled_va"]), (target, start, key)):
            require(body[:off].endswith(bytes.fromhex(op)) and dest(body, addr, off) == end, "destination")
            if key == REHASH:
                call = 0x1a7 if size == 729 else 0x1b7
                require(body[call:call+3].hex() == "41ffd5", "indirect reserve call")
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "other bytes")
    return result


def controls(source, target, base, fields, start):
    size = len(target)
    def reject(s, t, rows):
        try:
            check(s, t, base, rows, start)
        except ValueError:
            return
        raise ValueError("missed corruption")

    for i in range(size):
        for k in (0, 1):
            pair = [bytearray(source), bytearray(target)]
            pair[k][i] ^= 1
            reject(*pair, fields)
    for i, row in enumerate(fields):
        reject(source, target, fields[:i] + [dict(row, type=0)] + fields[i+1:])
    for body in (source[:-1], source + b"\0"):
        reject(body, target, fields)
        reject(source, body, fields)
    return dict(byte_flips=2*size, wrong_kind=len(fields), changed_extent=4)


def wrapper(node, probe, start, fn, nested, rels, symtab):
    size, loop, sites = layout(start)
    base = fn["st_value"]
    require(fn["st_size"] == size and fn["st_info"]["type"] == "STT_FUNC", "symbol")
    a, b = node.read(start, size), probe.read(base, size)
    tf, pf = parent.plain_frame(node, start, size), parent.plain_frame(probe, base, size)
    require(tf["cie_hex"] == pf["cie_hex"] and tf["fde_hex"][24:] == pf["fde_hex"][24:], "unwind")
    fields, ends = [], {}
    for r in rels:
        off = r["r_offset"] - base
        if not 0 <= off < size:
            continue
        x, y = sites[off], dest(b, base, off)
        sym = symtab.get_symbol(r["r_info_sym"])
        require(ends.setdefault(x, y) == y, "destination drift")
        row = dict(offset=off, width=4, type=r["r_info_type"], addend=r["r_addend"],
                   symbol=sym.name, compiled_va=y, target_va=x)
        if x in LOC or x == 0x7be6a4:
            section = probe.elf.get_section(sym["st_shndx"])
            require(section.name == (".rodata" if x == 0x7be6a4 else ".data.rel.ro"), "section")
            row.update(symbol_base=sym["st_value"], section=section.name)
        if x in SLOTS:
            helper, tag = SLOTS[x]
            require(tag in sym.name and node.relative[x] == helper and
                    probe.relative[y] == sym["st_value"], "GOT binding")
            f, = [f for f in node.fdes if f["start"] == helper]
            row.update(target_helper=helper, compiled_helper=probe.relative[y],
                       target_length=f["end"]-helper, compiled_length=sym["st_size"])
        elif x == ZERO:
            require(sym.name == "memset" and sym["st_value"] == 0, "memset")
            for img, ptr in ((node, x), (probe, y)):
                parent.imported(img, ptr, "memset")
        elif x == loop:
            require("10retain_mut17" in sym.name and sym["st_value"] == y == nested["source_fde"]["start"]
                    and sym["st_size"] == PATHS[start][2], "owner loop")
        elif x in LOC:
            row.update(target_location=location(node, x, x, True), compiled_location=location(probe, y, x, False))
        else:
            require(node.read(x, 69) == probe.read(y, 69) == MESSAGE, "message")
            row["message"] = MESSAGE.decode()
        fields.append(row)
    require(len(set(ends.values())) == len(ends), "alias")
    result = check(b, a, base, fields, start)
    rec = dict(start=start, end=start+size, comparison=result, symbol=fn.name, relocations=fields,
               target_fde=tf, source_fde=pf, target_body_sha256=digest(a), source_body_sha256=digest(b),
               controls=controls(b, a, base, fields, start), nested=nested)
    return rec, b


def analyse(node, path):
    probe = Image(path)
    syms = probe.elf.get_section_by_name(".symtab")
    rels = list(probe.elf.get_section_by_name(".rela.text").iter_relocations())
    functions = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    loops = [s for s in functions if "10retain_mut17" in s.name]
    wrappers = [s for s in functions if "15retain_in_order17" in s.name and s["st_size"] in (729,745)]
    require(len(wrappers) == len(loops) == len(PATHS), "family count")
    edges, records, bodies = {}, [], bytearray()
    for start, (caller, loop, length, role) in PATHS.items():
        call = node.read(caller, 5)
        require(call[0] == 0xe8 and dest(call, caller, 1) == start, "caller")
        child, = [s for s in loops if s["st_size"] == length]
        nested = inner(node, probe, child, loop, rels, syms, edges)
        off = min(layout(start)[2])
        fn, = [s for s in wrappers if dest(probe.read(s["st_value"], off+4), s["st_value"], off)
               == child["st_value"]]
        rec, body = wrapper(node, probe, start, fn, nested, rels, syms)
        rec.update(caller=caller, role=role, source_offset=len(bodies))
        records.append(rec)
        bodies.extend(body)
    require(len({r["source_fde"]["start"] for r in records}) == len(records), "wrapper alias")
    require(len(set(edges.values())) == len(edges), "inner alias")
    return records, bytes(bodies), digest(probe.elf.get_section_by_name(".text").data())


def cross_check(records, bodies):
    # Compare the two independently linked outputs without importing the peer masks.
    peer = HERE.parent / "RE-002-node115-vendored-p16-indexmap-retain"
    data = json.loads((peer / "records.json").read_bytes())
    require(data["target_sha256"] == SHA, "peer target")
    raw = (peer / "bodies.bin").read_bytes()
    results = {}
    for rec in records:
        other, = [r for r in data["windows"] if r["start"] == rec["start"]]
        n = rec["end"] - rec["start"]
        a, b = other["offset"], rec["source_offset"]
        body = raw[a:a+n]
        require(digest(body) == other["body_sha256"] and
                other["target_body_sha256"] == rec["target_body_sha256"], "peer body")
        def fields(row):
            return [(r["offset"], r["width"], r["type"]) for r in row["relocations"]]
        require(fields(rec) == fields(other), "peer masks")
        for left, right in zip(rec["relocations"], other["relocations"]):
            require(hex(left["target_va"]) in right["target"].split(), "peer destination")
        result = compare(bodies[b:b+n], body, rec["relocations"])
        require(result["relocation_qualified"], "peer differs outside fields")
        results[hex(rec["start"])] = result
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == SHA, "target")
    one, two = [analyse(node, args.directory/d/"release/pending_prune") for d in ("first", "second")]
    require(one == two, "build drift")
    records, body, text = one
    doc = dict(target_sha256=SHA, text_sha256=text, records=records, peer=cross_check(records, body))
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "record drift")
    print(SHA, "two builds agree", text, flush=True)
    for rec in records:
        for item in (rec, rec["nested"]):
            m = item["comparison"]
            print(hex(item["start"]), m["raw_equal_bytes"], "/", m["bytes"], "raw,",
                  m["equal_non_relocation_bytes"], "/", m["non_relocation_bytes"], "outside fields",
                  item.get("controls", {}), flush=True)
    print("IndexMap 2.7.1 vs 2.10.0 wrappers", sum(v["raw_equal_bytes"] for v in doc["peer"].values()),
          "raw,", sum(v["equal_non_relocation_bytes"] for v in doc["peer"].values()), "outside fields", flush=True)
    print("reserve_rehash", records[0]["relocations"][2], flush=True)


if __name__ == "__main__":
    main()
