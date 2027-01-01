"""RE-001 #3914. Trace #115 maintenance landing pads into both tree cursors."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-agent-tree-inserts"))
import verify as trees
from byte_progress import compare, digest, require

m = trees.m
PAIR, SINGLE = 0x39052e0, 0x39094e0
DROP = {0x3933940: PAIR, 0x3935f50: SINGLE}
BODIES = {PAIR: 938, SINGLE: 938, **dict.fromkeys(DROP, 139)}
GOT = {0x64df4a0: (0x635de30, "_rjem_sdallocx"), 0x64df830: (0x1680c10, "unwrap_failed")}
LOC = {0x646ebc0: (600, 48), 0x646ec38: (198, 39)}
NAV = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
PANIC = 0x64df4c0


def routes(body, va, frame, names, floor=0x5e4):
    """Decode this specific LPStart-omitted, ULEB128 call-site table."""
    lsda = bytes.fromhex(frame["lsda_hex"])
    require(lsda[:5] == bytes.fromhex("ff9b5d0159") and lsda[94:] == b"\x7f\0", "LSDA envelope")
    md = m.Cs(m.CS_ARCH_X86, m.CS_MODE_64)
    md.detail = True
    code = {i.address-va: i for i in md.disasm(body, va)}
    calls = [k for k, i in code.items() if i.mnemonic == "call"]
    labels = {}
    for k in calls:
        if k < floor:
            continue
        key = k + code[k].size - 4
        require(key in names, "call target name")
        labels[k] = names[key]
    pos = 5

    def read():
        nonlocal pos
        require(pos < 94, "ULEB bound")
        x = lsda[pos]
        pos += 1
        if x < 128:
            return x
        require(pos < 94 and 0 < lsda[pos] < 128, "ULEB continuation")
        pos += 1
        return (x & 127) + (lsda[pos-1] << 7)

    def trace(pc):
        # Follow forward execution through the cleanup. A backward jne
        # repeats the pair drain. Record one traversal and its exit.
        steps, seen = [], set()
        while pc:
            require(pc in code and pc >= floor and pc not in seen, "landing path")
            seen.add(pc)
            i = code[pc]
            if i.mnemonic == "jmp":
                pc = i.operands[0].imm-va
                continue
            if i.mnemonic == "jne":
                require(i.operands[0].imm-va == pc-20 and pc-20 in seen and steps[-2] == PAIR, "drain loop")
                steps.append("repeat")
            elif i.mnemonic == "call":
                steps.append(labels[pc])
                if labels[pc] in (PANIC, m.PLT):
                    return steps
            elif i.mnemonic != "nop":
                require(i.mnemonic in ("mov", "lea", "cmp"), "unexpected cleanup opcode")
                steps.append(bytes(i.bytes).hex())
            pc += i.size
        return steps

    rows = []
    while pos < 94:
        start, length, pad, action = [read() for _ in range(4)]
        end = start + length
        require(start in code and (end in code or end == len(body)) and length and
                (not rows or start >= rows[-1]["end"]), "range boundary")
        path = trace(pad)
        require(action in (0, 1) and bool(action) == (path == [PANIC]), "action")
        rows.append(dict(start=start, end=end, pad=pad, action=action, path=path,
                         calls=[j for j, c in enumerate(calls) if start <= c < end]))
    require(len(rows) == 15 and pos == 94, "call site count")
    return rows


def parent(node, img, symbols, rels, control, ranged=False):
    fn, = [s for s in symbols.iter_symbols() if "8maintain17" in s.name]
    x, y = m.START, fn["st_value"]
    size = 1652 if ranged else m.SIZE
    require(fn["st_size"] == size and fn["st_info"]["type"] == "STT_FUNC", "maintain")
    a, b = node.read(x, m.SIZE), img.read(y, size)
    targets, sources, linked, edges = {}, {}, {}, []
    for (i, u, op), (j, w, verb) in zip(m.references(a, x), m.references(b, y), strict=True):
        require(op == verb and linked.setdefault(u, w) == w, "caller binding")
        targets[i] = sources[j] = u
        r = rels[y+j]
        s = symbols.get_symbol(r["r_info_sym"])
        kind, add = r["r_info_type"], r["r_addend"]
        edges.append(dict(target_offset=i, linked_offset=j, target=u, linked=w,
                          symbol=s.name, opcode=op, kind=kind, addend=add))
        if op != "call":
            require(kind == 2 and s["st_value"] + add + 4 == w, "parent PC32")
            if u == 0x6493b60:
                require(m.location(node, u) == m.location(img, w) ==
                        ["indexmap/src/map/core/entry.rs", 202, 26], "bounds location")
            else:
                literal = m.primary.LITERALS[u]
                require(node.read(u, len(literal)) == img.read(w, len(literal)) == literal, "literal")
            continue
        if ranged and u == 0x4717440:
            require(kind == 4 and s["st_info"]["type"] == "STT_SECTION" and
                    s["st_value"] + add + 4 == w, "local hash call")
            local, = [f for f in symbols.iter_symbols() if f["st_value"] == w
                      and f["st_info"]["type"] == "STT_FUNC" and m.NAMES[u] in f.name]
            edges[-1].update(local=local.name, extent=local["st_size"])
            continue
        require(add == -4 and kind == (9 if u in m.GOT else 4), "call field")
        if u in m.GOT:
            require(node.relative[u] == m.GOT[u] and img.relative[w] == s["st_value"] and
                    m.ROLES[u] in s.name, "parent GOTPCREL")
        elif u == m.PLT:
            require(s.name == "_Unwind_Resume", "resume")
            m.primary.resume(node, u)
            m.primary.resume(img, w)
        else:
            require(s["st_value"] == w and m.NAMES[u] in s.name, "parent PLT32")
            if u in BODIES:
                require(s["st_size"] == BODIES[u], "cursor or drop")
    require(len(edges) == 31 and sorted(k-y for k in rels if y <= k < y+size) == list(sources),
            "parent relocation inventory")
    require(len(set(linked.values())) == len(linked) and
            [list(targets.values()).count(k) for k in BODIES] == [3, 2, 1, 4], "call multiplicity")
    t = m.frame(node, x)
    if ranged:
        p = img.extent(y, size)
        p["lsda_hex"] = img.read(p["lsda"], 96).hex()
        p["personality_slot"] = m.dest(bytes.fromhex(p["cie_hex"]), p["cie"], 19) - 4
        p["personality"] = img.relative[p["personality_slot"]]
    else:
        p = m.frame(img, y)
    require(t["personality"] == 0x5cad7b0 and p["personality"] == next(
        s["st_value"] for s in symbols.iter_symbols() if s.name == "rust_eh_personality"), "personality")
    def cfi(frame):
        cie = bytes.fromhex(frame["cie_hex"])
        fde = bytes.fromhex(frame["fde_hex"])
        return cie[:19]+cie[23:], fde[12:17]+fde[21:]

    tc, tf = cfi(t)
    if ranged:
        # Smaller range build frame and earlier epilogue. Require exactly
        # those CFI differences and the four trailing DW_CFA_nop bytes.
        require(tf.count(b"\x0e\xb0\x03") == 2 and tf.count(b"\x03\xb9\x05") == 1, "frame shape")
        require(tf[:4] == struct.pack("<I", m.SIZE), "target extent")
        tf = struct.pack("<I", size) + tf[4:]
        tf = (tf.replace(b"\x0e\xb0\x03", b"\x0e\x90\x03")
                .replace(b"\x03\xb9\x05", b"\x03\x99\x05"))
    require((tc, tf + bytes(4 if control or ranged else 0))
            == cfi(p), "parent CFI")
    floor = 0x5c4 if ranged else 0x5e4
    left, right = routes(a, x, t, targets), routes(b, y, p, sources, floor)
    # Pair iterator output moves from rsp+0x160 to rsp+0xf8. Preserve
    # both instruction streams and compare exactly the two changed uses.
    slots = {"4c8db42460010000": "4c8db424f8000000",
             "4883bc246001000000": "4883bc24f800000000"} if ranged else {}
    require(all(any(i in r["path"] for r in left) for i in slots), "output slots")
    for l, r in zip(left, right, strict=True):
        require(l["calls"] == r["calls"] and l["action"] == r["action"] and
                [slots.get(i, i) for i in l["path"]] == r["path"], "exception route")
    require(t["lsda_hex"] != p["lsda_hex"], "reassess raw LSDA")
    # Keep the table syntactically valid but send the first retain through
    # the second retain's pad. Also invert one drop argument and loop edge.
    table = bytearray.fromhex(p["lsda_hex"])
    table[7:9] = table[13:15]
    require(table != bytes.fromhex(p["lsda_hex"]), "distinct landing pads")
    redirected = routes(b, y, dict(p, lsda_hex=table.hex()), sources, floor)
    require(redirected[0]["path"] == right[1]["path"] != right[0]["path"], "pad redirect")
    changed = bytearray(b)
    changed[0x64a if ranged else 0x66a] ^= 1
    require(routes(bytes(changed), y, p, sources, floor) != right, "drop argument")
    changed = bytearray(b)
    changed[0x645 if ranged else 0x665] ^= 1
    try:
        routes(bytes(changed), y, p, sources, floor)
    except ValueError as exc:
        require(str(exc) == "drain loop", "wrong rejection")
    else:
        raise ValueError("changed drain edge")
    return linked, dict(target_frame=t, source_frame=p, edges=edges, target_routes=left,
                        source_routes=right, raw=sum(i == j for i, j in zip(a, b)),
                        target_hash=digest(a), source_hash=digest(b), compiled_hex=b.hex())


def analyse(node, path, control, ranged=False):
    img = m.Image(path)
    syms = img.elf.get_section_by_name(".symtab")
    rels = {r["r_offset"]: r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()}
    linked, caller = parent(node, img, syms, rels, control, ranged)
    loops = sorted(s["st_size"] for s in syms.iter_symbols() if "10retain_mut17" in s.name)
    require(loops == ([366, 502, 631, 1040, 1265] if control or ranged else [366, 481, 631, 677, 895]),
            "retain sizes")
    records = []
    selection = dict(BODIES)
    if ranged:
        import rehash
        prior, totals = rehash.analyse(node, path, allocator=True, range_caller=linked)
        entry, = [r for r in prior if r["start"] == 0x3ec7f10]
        drops = [(f["offset"], f["linked"]) for f in entry["fields"] if f["target"] == 0x392ffe0]
        require([o for o, _ in drops] == [991, 1012] and drops[0][1] == drops[1][1], "shared tree drop")
        linked[0x392ffe0] = drops[0][1]
        selection.update({0x392ffe0: 849, 0x4717440: 363, 0x45927a0: 471, 0x3ee64f0: 300})
        lookup, = [r for r in prior if r["start"] == 0x4716520]
        writer, = [f["linked"] for f in lookup["fields"] if f["target"] == 0x45927a0]
        linked[0x45927a0] = writer
        caller.update(insertion_totals=totals, insertions=prior)
    for x, n in selection.items():
        y = linked[x]
        a, b = node.read(x, n), img.read(y, n)
        trefs, srefs = m.references(a, x), m.references(b, y)
        row = dict(target=x, linked=y, size=n, target_sha256=digest(a), compiled_sha256=digest(b),
                   compiled_hex=b.hex(), raw=sum(i == j for i, j in zip(a, b)))
        records.append(row)
        if control and x not in DROP:
            require([i for i, _, _ in trefs][:3] == [229, 298, 499] and
                    [i for i, _, _ in srefs][:3] == [394, 454, 856], "reassess control")
            row.update(target_refs=trefs, linked_refs=srefs)
            continue
        lsda = {PAIR: 16, SINGLE: 16, 0x392ffe0: 11}.get(x, 0)
        if ranged:
            require(any(s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == y and s["st_size"] == n
                        for s in syms.iter_symbols()), "linked extent")
        t, left = trees.unwind(node, x, n, lsda, caller["target_frame"]["personality"])
        p, right = trees.unwind(img, y, n, lsda, caller["source_frame"]["personality"])
        if x == 0x392ffe0:
            left = (left[0], left[1] + bytes(4), left[2])
        require(left == right, "CIE/CFI/LSDA")
        fields = []
        for (i, u, op), (j, w, verb) in zip(trefs, srefs, strict=True):
            require(i == j and op == verb and linked.setdefault(u, w) == w, "destination")
            r = rels[y+i]
            kind, add = r["r_info_type"], r["r_addend"]
            s = syms.get_symbol(r["r_info_sym"])
            field = dict(offset=i, width=4, type=kind, addend=add, symbol=s.name,
                         symbol_va=s["st_value"], target=u, linked=w)
            if x in DROP:
                require(i == 119 and u == DROP[x] and kind == 4 and add == -4 and
                        s["st_value"] == w and m.NAMES[u] in s.name, "drop PLT32")
            elif x == 0x4717440:
                require(i == 117 and u == 0x45927a0 and kind == 4 and add == -4 and
                        s["st_value"] == w and m.NAMES[u] in s.name, "shared writer")
            elif x == 0x3ee64f0 and u in m.GOT:
                require(kind == 9 and add == -4 and node.relative[u] == m.GOT[u] and
                        img.relative[w] == s["st_value"] and m.ROLES[u] in s.name, "find panic GOT")
                field.update(target_function=m.GOT[u], source_function=img.relative[w])
            elif x == 0x3ee64f0:
                require(kind == 2 and s["st_value"] + add + 4 == w, "find location PC32")
                field["location"] = m.location(node, u)
                require(field["location"] == m.location(img, w), "find coordinates")
            elif u in GOT:
                address, tag = GOT[u]
                require(kind == 9 and add == -4 and node.relative[u] == address and
                        img.relative[w] == s["st_value"] and tag in s.name, "GOTPCREL")
                field.update(target_function=address, source_function=img.relative[w])
            else:
                require(kind == 2 and s["st_value"] + add + 4 == w and u in LOC, "PC32")
                for image, addr in ((node, u), (img, w)):
                    require(image.read(addr+8, 16) == struct.pack("<QII", len(NAV), *LOC[u]) and
                            image.read(image.relative[addr], len(NAV)) == NAV, "panic coordinates")
                field.update(path=NAV.decode(), coordinates=LOC[u])
            fields.append(field)
        require(sorted(k-y for k in rels if y <= k < y+n) == [f["offset"] for f in fields], "relocations")
        row.update(fields=fields, target_frame=t, source_frame=p, rejected=trees.controls(a, b, x, y, fields),
                   comparison=compare(b, a, fields))
    require(len(linked) == len(set(linked.values())), "unexpected alias")
    return dict(text_sha256=digest(img.elf.get_section_by_name(".text").data()), retain_sizes=loops,
                parent=caller, bodies=records)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("directory", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    node = m.Image(m.ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "target digest")
    print("node #115", trees.SHA)
    result = dict(target_sha256=trees.SHA)
    for cgu, path in [(5, "release/pending_prune"), (16, "control")]:
        first, second = [analyse(node, args.directory / k / path, cgu == 16) for k in ("first", "second")]
        require(first == second, "build drift")
        result[str(cgu)] = first
        print(cgu, "CGUs, two links", first["text_sha256"], "retain sizes", first["retain_sizes"])
        print("0x3be7fc0", first["parent"]["raw"], "/ 1684 raw, unmatched, 15 LSDA routes agree, 3 cleanup mutations detected")
        for row in first["bodies"]:
            print(hex(row["target"]), hex(row["linked"]), row["raw"], "/", row["size"], "raw", end=" ")
            if "comparison" not in row:
                print("different field positions, unmatched")
                continue
            q = row["comparison"]
            print(q["equal_non_relocation_bytes"], "/", q["non_relocation_bytes"], "non-relocation",
                  len(row["fields"]), "fields", row["rejected"], "rejected")
    data = (json.dumps(result, indent=2) + "\n").encode()
    out = HERE / "cleanup.json"
    if args.write:
        out.write_bytes(data)
    require(out.read_bytes() == data, "record drift")


if __name__ == "__main__":
    main()
