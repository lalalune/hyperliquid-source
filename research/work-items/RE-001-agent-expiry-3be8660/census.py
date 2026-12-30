"""RE-001 #3914. Rebuild and qualify the complete pending expiry caller."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"research/work-items/RE-001-agent-cursors-39094e0"))
import check as cursors
from check import compare, digest, m, require, trees

WINDOW_PREFIX = "node115-i3914-expiry-sweep-"
START, SIZE = 0x3be8660, 804
SITES = {
    0x48: (0x3ed2e10, "15retain_in_order17"),
    0xe7: (0x39094e0, "10dying_next17"),
    0x17b: (0x3ec5d20, "11erase_index17"),
    0x1a2: (0x4717440, "4hash17"),
    0x1b7: (0x3ed4360, "16swap_remove_full17"),
    0x1fe: (0x4717440, "4hash17"),
    0x20e: (0x3ed26e0, "12get_index_of17"),
    0x266: (0x4715f30, "11swap_remove17"),
    0x294: (0x64df4a0, "_rjem_sdallocx"),
    0x2b7: (0x39094e0, "10dying_next17"),
    0x2e1: (0x3935f50, "4drop17"),
    0x2e9: (0x64df4c0, "panic_in_cleanup"),
    0x307: (0x39094e0, "10dying_next17"),
    0x31a: (m.PLT, "_Unwind_Resume"),
    0x320: (0x64df4c0, "panic_in_cleanup"),
}
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
CONTROL = "06b5e2d34e2d1226fa235364cb7efebae5c9cebe6f1cfc2b8bfc195f10b167cd"
PROFILE = "d0c3ba9ac6a39c068171dfb9ebe466ba865aa5357593e3f8bd945a9ee6c06976"


def unwind(img, addr, personality):
    f = img.extent(addr, SIZE)
    cie, fde = (bytes.fromhex(f[k+"_hex"]) for k in ("cie", "fde"))
    slot = m.dest(cie, f["cie"], 19)-4
    require(img.relative[slot] == personality, "personality")
    data = img.read(f["lsda"], 44)
    require(data[:5] == bytes.fromhex("ff9b290122") and data[39:] == b"\x7f\0\0\0\0", "LSDA")
    pos = 5

    def uleb():
        nonlocal pos
        require(pos < 39, "LSDA bound")
        value = data[pos]
        pos += 1
        if value < 128:
            return value
        require(pos < 39 and 0 < data[pos] < 128, "LSDA continuation")
        pos += 1
        return (value & 127) + (data[pos-1] << 7)

    code = {i.address-addr: i for i in m.MD.disasm(img.read(addr, SIZE), addr)}
    routes = []
    end = 0
    while pos < 39:
        start, length, pad, action = uleb(), uleb(), uleb(), uleb()
        require(end <= start and start in code and length and pad in code, "landing pad")
        end = start+length
        require(end in code or end == SIZE, "end")
        calls = [i for i, ins in code.items() if start <= i < end and ins.mnemonic == "call"]
        routes.append([start, length, pad, action, calls])
    require(len(routes) == 6 and end == SIZE, "call sites")
    f.update(lsda_hex=data.hex(), routes=routes, personality=personality, slot=slot)
    return f, (cie[:19]+cie[23:], fde[12:17]+fde[21:], data)


def joint(node, img, tab, edges, personality, functions):
    """Connect the two callers through the same cursor, drop and hash bodies."""
    fn, = [s for s in functions if "8maintain17" in s.name]
    edges[m.START] = fn["st_value"]
    rels = list(img.elf.get_section_by_name(".rela.text").iter_relocations())
    rows = []
    for x in (m.START, 0x39052e0, 0x39094e0):
        size, y = cursors.SIZES[x], edges[x]
        require(any(s["st_value"] == y and s["st_size"] == size for s in functions), "joint size")
        tf, left = cursors.unwind(node, x, x, 0x5cad7b0)
        sf, right = cursors.unwind(img, y, x, personality)
        require(left == right, "joint frame")
        a, b = node.read(x, size), img.read(y, size)
        inventory = sorted((r["r_offset"]-y, r) for r in rels if y <= r["r_offset"] < y+size)
        fields = []
        for (i, u, op), (j, v, verb), (k, rel) in zip(
                m.references(a, x), m.references(b, y), inventory, strict=True):
            require(i == j == k and op == verb and edges.setdefault(u, v) == v, "joint destination")
            if u in (0x3933940, 0x3935f50):
                sym = tab.get_symbol(rel["r_info_sym"])
                add = rel["r_addend"]
                drop, = [s for s in functions if s["st_value"] == v and "drop_in_place" in s.name]
                require(rel["r_info_type"] == 4 and sym["st_info"]["type"] == "STT_SECTION" and
                        img.elf.get_section(sym["st_shndx"]).name == ".text" and
                        sym["st_value"]+add+4 == v and drop["st_size"] == 139, "cleanup call")
                data = dict(type=4, symbol=".text", addend=add, symbol_va=sym["st_value"], local=drop.name)
            else:
                data = cursors.reference(node, img, tab, rel, u, v)
                if "target_fn" in data:
                    require(edges.setdefault(data["target_fn"], data["linked_fn"]) == data["linked_fn"],
                            "joint GOT")
            fields.append(dict(offset=i, width=4, target=u, linked=v, **data))
        rows.append(dict(target=x, linked=y, size=size, target_hash=digest(a), compiled_hex=b.hex(),
                         target_frame=tf, source_frame=sf, fields=fields, comparison=compare(b, a, fields),
                         rejected=trees.controls(a, b, x, y, fields)))
    require([len(r["fields"]) for r in rows] == [31, 8, 8], "joint coverage")
    return rows


def removal(node, img, tab, edges, personality):
    """Resolve the admission variant's nonce deletion through RawTable::find."""
    roles = {0x3ec5d20: "11erase_index17", 0x4717440: "4hash17",
             0x3ed5ab0: "16swap_remove_full17", 0x3ee6e80: "4find17",
             0x3ee6fb0: "4find17", 0x39094e0: "10dying_next17"}
    slots = {0x64df4a0: (0x635de30, "_rjem_sdallocx"),
             0x64df6d0: (0x141e2da, "assert_failed"), 0x64df520: (0x1681da0, "add_overflow"),
             0x64df848: (0x1681e40, "sub_overflow"), 0x64df770: (0x1680bd0, "expect_failed"),
             0x64df620: (0x1680cbf, "panic_bounds_check")}
    rels = list(img.elf.get_section_by_name(".rela.text").iter_relocations())
    rows = []
    for x, size, length, padding in ((0x4715f30, 310, 12, 4), (0x3ed5ab0, 806, 16, 0),
                                     (0x3ee6e80, 300, 0, 0), (0x3ed26e0, 290, 0, 0),
                                     (0x3ed4360, 734, 0, 0), (0x3ee6fb0, 316, 0, 0),
                                     (0x3ec5d20, 371, 0, 0), (0x4717440, 363, 0, 0),
                                     (0x45927a0, 471, 0, 0), (0x3935f50, 139, 0, 0)):
        y = edges[x]
        tf, left = trees.unwind(node, x, size, length, 0x5cad7b0)
        sf, right = trees.unwind(img, y, size, length, personality)
        require(left[0] == right[0] and left[1]+bytes(padding) == right[1] and
                left[2:] == right[2:], "removal frame")
        a, b = node.read(x, size), img.read(y, size)
        references = sorted((r["r_offset"]-y, r) for r in rels if y <= r["r_offset"] < y+size)
        fields = []
        for (i, u, op), (j, v, verb), (k, rel) in zip(
                m.references(a, x), m.references(b, y), references, strict=True):
            require(i == j == k and op == verb, "removal sites")
            sym = tab.get_symbol(rel["r_info_sym"])
            kind, add = rel["r_info_type"], rel["r_addend"]
            field = dict(offset=i, width=4, type=kind, addend=add, symbol=sym.name,
                         symbol_va=sym["st_value"], target=u, linked=v)
            if u == 0x45927a0:
                field["local"] = m.local_writer(img, tab, sym, kind, add, v).name
                edges[u] = v
            elif u in roles:
                require(kind == 4 and add == -4 and op == "call" and roles[u] in sym.name
                        and sym["st_value"] == v == edges.setdefault(u, v), "removal call")
            elif u in slots:
                fn, tag = slots[u]
                require(kind == 9 and add == -4 and op == "call" and tag in sym.name and
                        node.relative[u] == fn and img.relative[v] == sym["st_value"]
                        == edges.setdefault(fn, img.relative[v]), "removal slot")
                field.update(target_fn=fn, linked_fn=img.relative[v])
            elif u == m.PLT:
                require(kind == 4 and add == -4 and sym.name == "_Unwind_Resume", "resume")
                m.primary.resume(node, u)
                m.primary.resume(img, v)
            else:
                require(kind == 2 and op == "lea" and sym["st_value"]+add+4 == v, "PC32")
                if u == 0x7be695:
                    require(node.read(u, 15) == img.read(v, 15) == b"index not found", "literal")
                else:
                    field["location"] = m.location(node, u)
                    require(field["location"] == m.location(img, v), "panic Location")
            fields.append(field)
        rows.append(dict(target=x, linked=y, size=size, target_hash=digest(a), compiled_hex=b.hex(),
                         target_frame=tf, source_frame=sf, fields=fields, comparison=compare(b, a, fields),
                         rejected=trees.controls(a, b, x, y, fields)))
    require([len(r["fields"]) for r in rows] ==
            [5, 17, 8, 8, 17, 8, 12, 1, 0, 1], "removal coverage")
    return rows


def verify(node, path):
    img = m.Image(path)
    text = digest(img.elf.get_section_by_name(".text").data())
    control = path.name == "5"
    admit = path.name == "admit"
    expected = "ef5c30c8ed3a969476d2f588196fd53edb52096c745ce034923e2d0d277f11f0" if admit else PROFILE
    require(text == (CONTROL if control else expected), "link drift")
    tab = img.elf.get_section_by_name(".symtab")
    functions = [s for s in tab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    fn, = [s for s in functions if "6expiry5sweep17" in s.name]
    y = fn["st_value"]
    require(fn["st_size"] == SIZE, "symbol size")
    personality, = [s["st_value"] for s in functions if s.name == "rust_eh_personality"]
    tf, left = unwind(node, START, 0x5cad7b0)
    sf, right = unwind(img, y, personality)
    require(left[:2] == right[:2] and (left[2] != right[2]) == control, "unwind")
    require(tf["routes"][1][:3] == [224, 394, 749] and tf["routes"][2][:3] == [618, 113, 0],
            "target ranges")
    if control:
        require(sf["routes"][1][:3] == [224, 396, 749] and sf["routes"][2][:3] == [620, 111, 0],
                "negative ranges")
    a, b = node.read(START, SIZE), img.read(y, SIZE)
    rels = [r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()
            if y <= r["r_offset"] < y+SIZE]
    rels.sort(key=lambda r: r["r_offset"])
    target, source = m.references(a, START), m.references(b, y)
    fields, edges, endpoints = [], {}, {}
    sizes = {f["start"]: f["end"]-f["start"] for f in node.fdes}
    for (i, u, op), (j, v, verb), rel, (off, (dest, tag)) in zip(
            target, source, rels, SITES.items(), strict=True):
        shift = 2 if control and off in (0x266, 0x294) else 0
        require(i == off and u == dest and j == i+shift and op == verb == "call", "sites")
        sym = tab.get_symbol(rel["r_info_sym"])
        kind = 9 if u in GOT else 4
        require(rel["r_offset"] == y+j and rel["r_info_type"] == kind, "relocation")
        if (control and i == 0x266) or (admit and i == 0x2e1):
            if admit:
                tag = "drop_in_place$LT$alloc..collections..btree..set..BTreeSet"
            require(sym["st_info"]["type"] == "STT_SECTION" and
                    img.elf.get_section(sym["st_shndx"]).name == ".text" and
                    sym["st_value"]+rel["r_addend"]+4 == v, "local removal")
            callee, = [f for f in functions if f["st_value"] == v and tag in f.name]
        else:
            require(rel["r_addend"] == -4 and tag in sym.name, "symbol")
            callee = sym
        field = dict(offset=i, width=4, type=kind, addend=rel["r_addend"], symbol=sym.name, callee=callee.name,
                     symbol_va=sym["st_value"], target=u, linked=v, source_offset=j)
        fields.append(field)
        if u == m.PLT:
            require(sym.name == tag and sym["st_shndx"] == "SHN_UNDEF", "resume")
            m.primary.resume(node, u)
            m.primary.resume(img, v)
            continue
        if u in GOT:
            require(node.relative[u] == GOT[u], "target slot")
            u, v = GOT[u], img.relative[v]
        require(v == callee["st_value"] and callee["st_info"]["type"] == "STT_FUNC"
                and edges.setdefault(u, v) == v, "linked callee")
        if u in endpoints:
            continue
        size, linked_size = sizes[u], callee["st_size"]
        require([f["end"] for f in img.fdes if f["start"] == v] == [v+linked_size], "callee FDE")
        t, s = node.read(u, size), img.read(v, linked_size)
        info = dict(target=u, linked=v, target_size=size, linked_size=linked_size,
                    target_sha=digest(t), linked_sha=digest(s))
        if u == 0x4715f30 and not admit:
            require((size, linked_size) == (310, 644 if control else 647), "nonce removal")
            placed = HERE.parents[2]/"research/work-items/RE-002-node115-indexmap-wave21-erase-link/linked-code.bin"
            require(placed.read_bytes()[4048:4358] == t, "separate placement")
        else:
            require(size == linked_size, "callee extent")
            info["raw_equal"] = sum(p == q for p, q in zip(t, s, strict=True))
        endpoints[u] = info
    require(len(set(edges.values())) == len(edges) == 10, "callee alias")
    # Bind the longer linked swap_remove to the nonce map through the
    # independent typed accessor and its own nested calls.
    nonce = 0x4715f30
    accessor, = [s for s in functions if "6expiry10drop_nonce17" in s.name]
    entry = accessor["st_value"]
    code = img.read(entry, accessor["st_size"])
    base = 4 if control else 0
    require(code[base:base+7] == bytes.fromhex("4881c6d8000000") and
            code[base+7] == (0xe8 if control else 0xe9), "nonce offset")
    require(m.dest(code, entry, 12 if control else 8) == edges[nonce], "nonce accessor")
    t = node.read(nonce, 310)
    size = endpoints[nonce]["linked_size"]
    s = img.read(edges[nonce], size)
    calls = [(i, u) for i, u, op in m.references(t, nonce) if op == "call"]
    other = [(i, u) for i, u, op in m.references(s, edges[nonce]) if op == "call"]
    require(calls == [(139, 0x3ec5d20), (198, 0x4717440), (217, 0x3ed5ab0),
                      (298, 0x64df4a0), (306, m.PLT)], "target nonce route")
    require(len(other) == 5 and other[0][1] == edges[0x3ec5d20] and
            img.relative[other[3][1]] == edges[0x635de30], "linked nonce route")
    m.primary.resume(img, other[4][1])
    if admit:
        require(other[1][1] == edges[0x4717440], "nonce hash")
    nested = [(2, "16swap_remove_full17")]
    if not admit:
        nested.append((1, "Hasher5write"))
    for index, tag in nested:
        require(any(tag in f.name and f["st_value"] == other[index][1] for f in functions),
                "nonce helper role")
    endpoints[nonce].update(accessor=entry, accessor_hex=code.hex(),
                            target_calls=calls, linked_calls=other)
    q = compare(b, a, fields)
    require(q["relocation_qualified"] != control, "control outcome")
    row = dict(start=START, end=START+SIZE, linked=y, symbol=fn.name, text_sha256=text,
               target_hash=digest(a), source_offset=0, source_body_sha256=digest(b), target_frame=tf, source_frame=sf,
               comparison=q, relocations=fields, endpoints=list(endpoints.values()))
    if admit:
        row["removal"] = removal(node, img, tab, edges, personality)
        row["joint"] = joint(node, img, tab, edges, personality, functions)
    if control:
        row["compiled_hex"] = b.hex()
    else:
        row["rejected"] = trees.controls(a, b, START, y, fields)
        for k in range(len(fields)):
            require(not compare(b, a, fields[:k]+fields[k+1:])["relocation_qualified"], "omission")
    return row, b


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r['comparison']['relocation_qualified'] and len(r['relocations']) == 15
            and bodies_sha == r['source_body_sha256'] and r['text_sha256'] == PROFILE, 'unverified caller')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    window = dict(
        id=WINDOW_PREFIX + '3be8660', component='l1-shared', target='node115',
        label='Pending agent expiry, protected lookup and nonce removal (0x3be8660)',
        start=START, end=START + SIZE, target_body_sha256=r['target_hash'],
        source=dict(path=binary, encoding='binary', offset=0, length=SIZE, body_sha256=bodies_sha),
        source_kind='Independent Rust 1.95.0 ThinLTO probe',
        boundary_basis='Complete #115 and linked .text FDEs, STT_FUNC and 15 checked .rela.text fields',
        evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, evidence: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = m.Image(ROOT/"artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "target")
    site = node.read(0x2be3ecd, 6)
    require(site[:2] == b"\xff\x15" and m.dest(site, 0x2be3ecd, 2) == 0x64e7900 and
            node.relative[0x64e7900] == START, "caller")
    print("RE-001 #3914 node #115", trees.SHA, flush=True)
    builds = [[verify(node, args.root/side/units) for units in ("5", "6", "admit")]
              for side in ("first", "second")]
    require(builds[0] == builds[1], "repeat build")
    (control, _), (record, body), (extra, other_body) = builds[0]
    extra["compiled_hex"] = other_body.hex()
    for units, row in ((5, control), (6, record), ("6+admit", extra)):
        print("two links", units, row["text_sha256"], hex(row["linked"]), flush=True)
        q = row["comparison"]
        print("raw", q["raw_equal_bytes"], "of", SIZE, "outside target fields",
              q["equal_non_relocation_bytes"], "of", q["non_relocation_bytes"],
              "qualified", q["relocation_qualified"], flush=True)
        print("ranges", row["source_frame"]["routes"], flush=True)
    for f in record["relocations"]:
        print(hex(f["offset"]), f["type"], hex(f["target"]), hex(f["linked"]), f["symbol"], flush=True)
    for r in record["endpoints"]:
        print("callee", hex(r["target"]), hex(r["linked"]), r["target_size"], r["linked_size"],
              "raw", r.get("raw_equal", "unequal extents"), flush=True)
    print("rejected", record["rejected"], "and 15 omissions", flush=True)
    for r in extra["removal"] + extra["joint"]:
        print(hex(r["target"]), hex(r["linked"]), r["size"], "bytes",
              r["comparison"]["raw_equal_bytes"], "raw", r["comparison"]["equal_non_relocation_bytes"],
              "outside", len(r["fields"]), "fields", r["rejected"], "rejected", flush=True)
    doc = dict(target_sha256=trees.SHA, records=[record], control=control, admit=extra)
    for name, raw in (("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)):
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)


if __name__ == "__main__":
    main()
