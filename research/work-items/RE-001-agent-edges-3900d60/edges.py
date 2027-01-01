"""RE-001 #3914. Follow maintenance edges across five relinks."""
import argparse
from collections import Counter, defaultdict
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-001-agent-cursors-39094e0")
import check as cursors
from check import c, compare, digest, m, require, trees, vacant
import rehash

# Reuse the seven reviewed removal extents and the jump table decoder.
spec = importlib.util.spec_from_file_location(
    "removal", HERE.parent/"RE-001-pending-tree-35c0cf0"/"census.py")
removal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(removal)
PENDING = {0x3ed2e10, 0x3d96e50, *removal.FUNCTIONS}

# Four retain wrappers are reached from maintain. The profile has a second
# root for the fifth wrapper, selected through the expiry call in each ELF.
DIRECT = {**{x: tag for x, (_, tag) in removal.FUNCTIONS.items()},
          **m.NAMES, **dict.fromkeys(c.DROP, "drop_in_place"), **{x: v[2] for x, v in trees.BODIES.items()},
          **{x: v[0] for x, v in rehash.CLEANUP.items()},
          **{v[1]: "10retain_mut17" for v in m.family.PATHS.values()},
          vacant.FINISH: "11finish_grow17", cursors.PENDING: "4drop17"}
SLOTS = {**cursors.SLOTS, **m.family.SLOTS,
         **{x: (va, rehash.TAGS[x]) for x, va in rehash.SLOTS.items()},
         0x64df6a8: (0x5c827a0, "rust_alloc_error_handler"),
         0x64e0a98: (0x1689420, "Display3fmt"),
         0x64e1f28: (0x1680e40, "panic_nounwind_nobacktrace"),
         0x64e1f30: (0x5c826c0, "rust_begin_unwind")}
IMPORTS = {**trees.IMPORTS, **rehash.IMPORTS}
LEAVES = {0x6355830, 0x63577f0, 0x635a790, 0x635a7a0, 0x635de30,
          0x5c827a0, 0x1689420, 0x1680e40, 0x5c826c0}
LITERALS = {**m.primary.LITERALS, **rehash.TEXT, **trees.MESSAGES,
            0x7be6a4: m.family.MESSAGE, 0x456d73: b"capacity overflow",
            0x46e992: b"called `Option::unwrap()` on a `None` value",
            0x46e9bd: b"panic in a destructor during cleanup",
            0x46eadd: b"attempt to add with overflow",
            0x46eaf9: b"attempt to multiply with overflow",
            0x46eb80: b"attempt to subtract with overflow"}
LENGTHS = {**removal.TEXT, **m.TABLES, 0x4511c0: 16, 0x4522f0: 16}
FORMATS = {0x43dd52, 0x4400ef, 0x445a7f, 0x447d95}
GAP = 0x3da7d60


def data(node, img, u, v):
    if u in LITERALS or u in LENGTHS or u in FORMATS:
        if u in FORMATS:
            window = node.read(u, 96)
            require(b"\0" in window, 'unterminated format string')
            size = window.index(b"\0") + 1
        else:
            size = LENGTHS[u] if u in LENGTHS else len(LITERALS[u])
        value = node.read(u, size)
        require(value == img.read(v, size) == LITERALS.get(u, value), "constant")
        return value.hex()

    def location(image, ptr):
        length, line, col = struct.unpack("<QII", image.read(ptr+8, 16))
        require(0 < length < 256, "location extent")
        path = image.read(image.relative[ptr], length)
        if path.startswith(b"/rustc/"):
            return [path.decode(), line, col]
        return m.location(image, ptr)

    loc = location(node, u)
    require(loc == location(img, v), f"location {u:x}")
    return loc


def frame(image, va, x, size, personality):
    if x in cursors.SIZES:
        return cursors.unwind(image, va, x, personality)
    if x in (0x3edbd80, 0x3ee2470):
        return rehash.unwind(image, va, size, 64 if x == 0x3edbd80 else 76, personality)
    length = 17 if x in (0x3d97260, 0x3d97a90) else 56 if x in trees.ALLOCATIONS else 0
    if x == 0x3d96e50:
        length = 48
    if x == GAP:
        length = 23
    if x == 0x3d3a760:
        length = 11
    return trees.unwind(image, va, size, length, personality)


# Dependency placement evidence is independent of the unplaced probe. These
# slices correspond to the nine dependency windows at base 80ec0ff75d.
JEMALLOC = "RE-002-node115-jemalloc-source-link/linked-code.bin"
PLACED = {
    0x6355830: (JEMALLOC, 50066, 194),
    0x63577f0: (JEMALLOC, 58166, 12182),
    0x635a790: (JEMALLOC, 70348, 11),
    0x635a7a0: (JEMALLOC, 70359, 7975),
    0x635de30: (JEMALLOC, 84307, 165),
    0x1680e40: ("RE-002-node115-sysroot-call-link/linked-code.bin", 3274, 30),
    0x1689420: ("RE-002-node115-sysroot-shared-bindings-link/linked-code.bin", 5184, 266),
    0x5c826c0: ("RE-002-node115-std-table-link/linked-code.bin", 24144, 29),
    0x5c827a0: ("RE-001-node115-reserve-growth/linked.bin", 0, 19),
}


def check_tls(node, img, rows):
    # The target is stripped. Locate the named probe initializer independently
    # inside the target's file-backed TLS segment before reading immediates.
    symbol, = [s for s in img.elf.get_section_by_name(".symtab").iter_symbols()
               if s.name == "_rjem_je_tsd_tls"]
    require(symbol["st_info"]["type"] == "STT_TLS" and symbol["st_size"] == 2632, "TLS object")
    pos, size = symbol["st_value"], symbol["st_size"]
    template = img.elf.get_section_by_name(".tdata").data()[pos:pos+size]
    require(len(template) == size, "truncated TLS template")

    def geometry(image):
        seg, = [p for p in image.elf.iter_segments() if p["p_type"] == "PT_TLS"]
        td = image.elf.get_section_by_name(".tdata")
        data = td.data()
        require(td["sh_addr"] == seg["p_vaddr"] and len(data) == seg["p_filesz"]
                and data.endswith(template) and data.find(template) == len(data)-size, "TLS initializer")
        align = seg["p_align"]
        span = (seg["p_memsz"] + align - 1) // align * align
        tb = image.elf.get_section_by_name(".tbss")
        require(seg["p_vaddr"]+span == tb["sh_addr"]+tb["sh_size"], "TLS end")
        return len(data)-size-span

    left, right = geometry(node), geometry(img)
    require((left, right) == (-0x10a8, -0xa78), "TLS displacement")
    sites = []
    for x, row in rows.items():
        for f in row["separate_placement"]["fields"]:
            if f["type"] != 22:
                continue
            require((f["symbol"], f["base"], f["addend"]) == (symbol.name, pos, -4), "GOTTPOFF")
            off = f["offset"]
            a, b = node.read(x+off-3, 7), img.read(row["linked"]+off-3, 7)
            require(a[:3] == b[:3] and a[0] in (0x48, 0x49) and a[1] == 0xc7
                    and a[2] & 0xf8 == 0xc0, "relaxed mov")
            for code, delta in ((a, left), (b, right)):
                require(code[3:] == struct.pack("<i", delta), "TLS immediate")
            sites.append((x, off))
    require(sorted(sites) == [(0x6355830, 31), (0x63577f0, 57), (0x63577f0, 1635),
                              (0x635a7a0, 145), (0x635a7a0, 503), (0x635de30, 47)], "TLS sites")


def endpoints(node, img, records, inventory, syms, profile):
    leaves = {r["target"]: r for r in records if r["target"] in LEAVES}
    require(set(leaves) == set(PLACED) == LEAVES, "leaf inventory")
    for x, row in leaves.items():
        path, start, length = PLACED[x]
        target = node.read(x, row["extent"])
        placed = (m.ROOT / "research/work-items" / path).read_bytes()[start:start+length]
        require(len(target) == length and placed == target, f"placement {x:x}")
        uses = []
        for caller in records:
            if caller.get("duplicate"):
                continue
            for field in caller.get("fields", []):
                if field.get("target_fn") != x:
                    continue
                require(field["type"] == 9 and field["linked_fn"] == row["linked"]
                        and field["symbol"] == row["symbol"], "endpoint alias")
                uses.append([caller["target"], field["offset"]])
        require(uses, "unreferenced leaf")
        source = img.read(row["linked"], row["linked_extent"])
        detail = dict(path=path, offset=start, size=length, sha256=digest(placed), uses=uses)
        if length == len(source):
            diff = [i for i, (a, b) in enumerate(zip(target, source, strict=True)) if a != b]
            detail.update(raw_equal_bytes=length-len(diff), differences=diff)
        if profile:
            require(length == len(source), "profile leaf extent")
            # Keep these descriptive counts separate. Only the TLS
            # fields receive an independent geometry check below.
            fields, covered = [], set()
            for rel in inventory:
                off = rel["r_offset"] - row["linked"]
                if not 0 <= off < length:
                    continue
                kind = rel["r_info_type"]
                positions = set(range(off, off+4))
                require(kind in (2, 4, 9, 22, 42) and off+4 <= length
                        and not covered.intersection(positions), "leaf field")
                sym = syms.get_symbol(rel["r_info_sym"])
                fields.append(dict(offset=off, type=kind, symbol=sym.name, base=sym["st_value"],
                                   addend=rel["r_addend"]))
                covered.update(positions)
            require(set(diff) <= covered, "difference outside leaf fields")
            detail.update(fields=fields, outside=length-len(covered), compiled_hex=source.hex())
        row["separate_placement"] = detail
    if profile:
        check_tls(node, img, leaves)


def pending_routes(body, base, frame, names):
    """Check every pending LSDA range and follow both cleanup branch outcomes."""
    code = {i.address-base: i for i in m.MD.disasm(body, base)}
    calls = {k: names[k+i.size-4] for k, i in code.items() if i.mnemonic == "call"}
    raw = bytes.fromhex(frame["lsda_hex"])
    require(raw[:4] == bytes.fromhex("ffff0130") and len(raw) == 52, "expiry LSDA")
    pos = 4

    def read():
        nonlocal pos
        require(pos < len(raw), "pending operand")
        val = raw[pos]
        pos += 1
        if val < 128:
            return val
        require(pos < len(raw) and 0 < raw[pos] < 128, "pending ULEB")
        pos += 1
        return (val & 127) + (raw[pos-1] << 7)

    def cleanup(pc, empty):
        path = []
        while pc:
            require(pc >= 0x37b and pc in code, "pending cleanup boundary")
            ins = code[pc]
            if pc in calls:
                path.append(calls[pc])
                if path[-1] == m.PLT:
                    return path
            if ins.mnemonic.startswith("j"):
                dest = ins.operands[0].imm-base
                require(ins.mnemonic in ("je", "jmp") and dest > pc, "pending cleanup jump")
                if ins.mnemonic == "jmp" or empty:
                    pc = dest
                    continue
            pc += ins.size
        return path

    routes = []
    end = 0
    covered = []
    while pos < len(raw):
        start, size, pad, action = read(), read(), read(), read()
        require(end <= start and start in code and size and not action, "pending call site")
        end = start+size
        require(end in code or end == len(body), "pending range")
        sites = [k for k in calls if start <= k < end]
        covered.extend(sites)
        routes.append(dict(start=start, end=end, pad=pad, calls=sites,
                           empty=cleanup(pad, True), allocated=cleanup(pad, False)))
    require(len(routes) == 8 and covered == list(calls) and len(calls) == 13, "pending coverage")
    resume, release, move = m.PLT, 0x64df4a0, 0x64df568
    for row, expected in zip(routes, ([release, resume], [release, resume], [], [move, resume],
                                     [release, move, resume], [release, move, resume],
                                     [move, resume], []), strict=True):
        require(row["allocated"] == expected and row["empty"] == [u for u in expected if u != release],
                "pending cleanup destinations")
    return routes


def pending_root(node, img, funcs, syms, rels):
    # Only the call is compared here. The probe takes the map directly.
    caller = node.read(0x2be3ecd, 6)
    require(caller[:2] == b"\xff\x15" and m.dest(caller, 0x2be3ecd, 2) == 0x64e7900
            and node.relative[0x64e7900] == 0x3be8660, "expiry GOT")
    node.extent(0x3be8660, 804)
    root, = [s for fs in funcs.values() for s in fs if "pending_prune5prune17" in s.name]
    addr = root["st_value"]
    img.extent(addr, root["st_size"])
    site = addr + 0x2c
    rel = rels[site+1]
    sym = syms.get_symbol(rel["r_info_sym"])
    x = 0x3ed2e10
    y = sym["st_value"]
    require(rel["r_info_type"] == 4 and rel["r_addend"] == -4 and DIRECT[x] in sym.name,
            "pending PLT32")
    for elf, ins, dest in ((node, 0x3be86a7, x), (img, site, y)):
        call = elf.read(ins, 5)
        require(call[0] == 0xe8 and m.dest(call, ins, 1) == dest, "pending destination")
    return dict(caller=addr, site=site, target=x, linked=y, symbol=sym.name)


def evidence(node, path):
    gap = {"append": GAP, "drain": 0x3d97890, "trim": None, "pairs": None, "profile": None}[path.name]
    img = m.Image(path)
    syms = img.elf.get_section_by_name(".symtab")
    funcs = defaultdict(list)
    for symbol in syms.iter_symbols():
        if symbol["st_info"]["type"] == "STT_FUNC":
            funcs[symbol["st_value"]].append(symbol)
    start, = [va for va, fs in funcs.items() for s in fs if "8maintain17" in s.name]
    personality, = [va for va, fs in funcs.items() for s in fs if s.name == "rust_eh_personality"]
    sizes = {f["start"]: f["end"]-f["start"] for f in node.fdes}
    inventory = list(img.elf.get_section_by_name(".rela.text").iter_relocations())
    rels = {r["r_offset"]: r for r in inventory}
    require(len(rels) == len(inventory), "duplicate relocation")
    queue = [(m.START, start)]
    supplement = {}
    if path.name == "profile":
        root = pending_root(node, img, funcs, syms, rels)
        supplement["pending"] = root
        queue.append((root["target"], root["linked"]))
    seen, reverse, records, constants = {}, {}, [], {}
    for x, y in queue:
        if y in reverse:
            require(reverse[y] == x, "unexpected folding")
            continue
        duplicate = x in seen
        require(not duplicate or x == vacant.FINISH, f"endpoint split {x:x}")
        reverse[y] = x
        seen[x] = y
        length = sizes[x]
        linked_size, = {s["st_size"] for s in funcs[y]}
        if x in LEAVES or x == gap:
            partial = {}
            if x == 0x3d97890:
                require((length, linked_size) == (502, 483), "reassess nonce")
                partial.update(compiled_hex=img.read(y, linked_size).hex())
            if x == GAP:
                # The target calls fold. This closure instead calls insert_entry
                # directly. Only the independent merge consumer reaches its fold.
                a, b = node.read(x, length), img.read(y, linked_size)
                target_refs, linked_refs = m.references(a, x), m.references(b, y)
                require(len(target_refs) == 12 and len(linked_refs) == 14, "closure sites")
                require([i for i, u, op in target_refs if u == 0x64e9588] == [0xd3, 0x1bc]
                        and node.relative[0x64e9588] == 0x43bc600, "growth calls")
                slots = []
                for off in (0xe4, 0x1cc):
                    slot = m.dest(b, y, off)
                    rel = rels[y+off]
                    sym = syms.get_symbol(rel["r_info_sym"])
                    require((off, slot, "call") in linked_refs and rel["r_info_type"] == 9
                            and rel["r_addend"] == -4 and "8grow_one17" in sym.name
                            and img.relative[slot] == sym["st_value"], "growth slot")
                    slots.append(slot)
                require(slots[0] == slots[1], "growth split")
                queue.append((0x43bc600, img.relative[slots[0]]))

                merge, = [s for fs in funcs.values() for s in fs if "pending_prune5merge17" in s.name]
                base = merge["st_value"]
                body = img.read(base, merge["st_size"])
                def direct(buf, va, off, name):
                    rel = rels[va+off]
                    sym = syms.get_symbol(rel["r_info_sym"])
                    dest = m.dest(buf, va, off)
                    require(buf[off-1] == 0xe8 and rel["r_info_type"] == 4
                            and sym["st_value"]+rel["r_addend"]+4 == dest
                            and any(name in f.name for f in funcs[dest]), "partial direct call")
                    return dest
                fold = direct(body, base, 0x37, "4fold17")
                require((0x358, 0x3d3a760, "call") in target_refs
                        and all(addr != fold for _, addr, _ in linked_refs), "fold change")
                queue.append((0x3d3a760, fold))
                entry = direct(b, y, 0x3d6, "12insert_entry17")
                require(m.dest(node.read(0x3d3a760, 459), 0x3d3a760, 0x85) == 0x370e9c0
                        and m.dest(img.read(fold, 459), fold, 0x85) == entry, "shared entry")
                partial.update(target_refs=target_refs, compiled_hex=b.hex(), linked_refs=linked_refs,
                               merge=base, merge_bytes=body.hex(), fold=fold, entry=entry)
                require((length, linked_size) == (984, 1369), "reassess closure")
            linked_fde, = [f for f in img.fdes if f["start"] == y and f["end"] == y+linked_size]
            records.append(dict(target=x, linked=y, extent=length, linked_extent=linked_size,
                                source_fde=linked_fde, symbol=funcs[y][0].name,
                                target_sha=digest(node.read(x, length)),
                                source_sha=digest(img.read(y, linked_size)), **partial))
            continue
        require(length == linked_size, f"size {x:x}")
        a, b = node.read(x, length), img.read(y, length)
        tf, left = frame(node, x, x, length, 0x5cad7b0)
        sf, right = frame(img, y, x, length, personality)
        pad = len(right[1]) - len(left[1])
        require(left[0] == right[0] and left[2:] == right[2:] and pad in (-4, 0, 4)
                and left[1] + bytes(max(0, pad)) == right[1] + bytes(max(0, -pad)), f"frame {x:x}")
        fields = []
        offsets = sorted(k-y for k in rels if y <= k < y+length)
        for (i, u, op), (j, v, verb), k in zip(m.references(a, x), m.references(b, y), offsets, strict=True):
            require(i == j == k and op == verb, "unaligned reference")
            rel = rels[y+k]
            sym = syms.get_symbol(rel["r_info_sym"])
            kind, add = rel["r_info_type"], rel["r_addend"]
            row = dict(offset=i, width=4, target=u, linked=v, type=kind,
                       symbol=sym.name, base=sym["st_value"], addend=add)
            if u in IMPORTS:
                require(kind == 9 and add == -4 and sym.name == IMPORTS[u], "import")
                for elf, slot in ((node, u), (img, v)):
                    trees.filt.imported(elf, slot, sym.name)
            elif u in SLOTS:
                fn, role = SLOTS[u]
                require(kind == 9 and add == -4 and role in sym.name and node.relative[u] == fn
                        and img.relative[v] == sym["st_value"], f"GOT {u:x}")
                row.update(target_fn=fn, linked_fn=img.relative[v])
                queue.append((fn, img.relative[v]))
            elif u == m.PLT:
                require(kind == 4 and add == -4 and sym.name == "_Unwind_Resume", "PLT")
                m.primary.resume(node, u)
                m.primary.resume(img, v)
            elif u in DIRECT:
                require(kind == 4 and sym["st_value"]+add+4 == v and op == "call", "direct")
                if sym["st_info"]["type"] == "STT_SECTION":
                    require(img.elf.get_section(sym["st_shndx"]).name == ".text", "local section")
                else:
                    require(add == -4 and DIRECT[u] in sym.name, "call symbol")
                local, = [s for s in funcs[v] if DIRECT[u] in s.name]
                row.update(function=local.name)
                queue.append((u, v))
            else:
                require(kind == 2 and sym["st_value"]+add+4 == v, f"PC32 {u:x}")
                if u == removal.TABLE:
                    require(x == removal.LOWER and op == "lea", "dispatch load")
                    actual = removal.dispatch(node, img, syms, y, v)
                else:
                    actual = data(node, img, u, v)
                require(constants.setdefault(u, actual) == actual, "constant drift")
            fields.append(row)
        if x in removal.FUNCTIONS:
            require(length == removal.FUNCTIONS[x][0] and
                    [(f["offset"], f["target"]) for f in fields if f["type"] == 4]
                    == removal.EDGES.get(x, []), "removal path")
        q = compare(b, a, fields)
        rec = dict(duplicate=duplicate, target=x, linked=y, extent=length, target_sha=digest(a), compiled_hex=b.hex(),
                   comparison=q, fields=fields, target_frame=tf, linked_frame=sf, padding_delta=pad)
        if x == 0x3d96e50:
            names = {f["offset"]: f["target"] for f in fields}
            routes = pending_routes(a, x, tf, names)
            require(routes == pending_routes(b, y, sf, names), "pending LSDA routes")
            rec.update(routes=routes)
        if x == m.START:
            expected = [] if path.name in ("pairs", "profile") else [*range(554, 572), 574]
            require(q["non_relocation_difference_offsets"] == expected and
                    q["relocation_qualified"] == (not expected), "reassess key copy")
            names = {f["offset"]: f["target"] for f in fields}
            routes = c.routes(a, x, tf, names)
            require(len(names) == 31 and routes == c.routes(b, y, sf, names) and len(routes) == 15, "pads")
            rec.update(routes=routes)
        if x != m.START or path.name in ("pairs", "profile"):
            require(q["relocation_qualified"], f"body {x:x}")
            rec.update(controls=trees.controls(a, b, x, y, fields))
        records.append(rec)
    if path.name in ("pairs", "profile"):
        endpoints(node, img, records, inventory, syms, path.name == "profile")
    return dict(text=digest(img.elf.get_section_by_name(".text").data()), rows=records, data=constants, **supplement)


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = m.Image(m.ROOT/"artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "target digest")
    caller = node.read(0x2be4149, 6)
    require(caller[:2] == b"\xff\x15" and m.dest(caller, 0x2be4149, 2) == 0x64e7908
            and node.relative[0x64e7908] == m.START, "caller GOT")
    old = json.loads((cursors.HERE/"comparison.json").read_text())
    require(old["target_sha256"] == trees.SHA, "baseline target")
    builds = []
    for name in ("first", "second"):
        root = args.build/name
        before = m.Image(root/"before")
        require(digest(before.elf.get_section_by_name(".text").data()) == old["text_sha256"], "control")
        for gap in old["gaps"]:
            body = bytes.fromhex(gap["compiled_hex"])
            require(before.read(gap["linked"], len(body)) == body, "baseline gap")
        builds.append([evidence(node, root/label) for label in ("append", "drain", "trim", "pairs", "profile")])
    variants, other = builds
    require(variants == other, "repeat build")
    print("node #115", trees.SHA)
    print("two controls", old["text_sha256"])
    for label, result in zip(("append", "drain", "trim", "pairs", "profile"), variants, strict=True):
        summarize(result, label)
    record = HERE/"edges.json"
    doc = dict(target_sha256=trees.SHA, before_text=old["text_sha256"],
               append=variants[0], drain=variants[1], trim=variants[2], pairs=variants[3], profile=variants[4])
    data_bytes = (json.dumps(doc, separators=(",", ":"))+"\n").encode()
    if args.write:
        record.write_bytes(data_bytes)
    require(record.read_bytes() == data_bytes, "record drift")


def summarize(result, label):
    counts, kinds = Counter(), Counter()
    print("two links", label, result["text"])
    for r in result["rows"]:
        x, y = r["target"], r["linked"]
        if "comparison" not in r:
            if "separate_placement" in r:
                d = r["separate_placement"]
                print(hex(x), hex(y), "leaf uses", len(d["uses"]), "placed equal", r["extent"],
                      "probe size", r["linked_extent"], "raw equal", d.get("raw_equal_bytes", "unaligned"))
            else:
                print(hex(x), hex(y), "uncompared", r["extent"], r["linked_extent"])
            continue
        q = r["comparison"]
        status = "duplicate" if r["duplicate"] else "matched" if q["relocation_qualified"] else "miss"
        print(hex(x), hex(y), status, q["raw_equal_bytes"], "/", r["extent"], "raw",
              q["equal_non_relocation_bytes"], "/", q["non_relocation_bytes"], "outside",
              len(r["fields"]), "fields, FDE padding delta", r["padding_delta"])
        if status == "matched":
            counts.update(fdes=1, raw_equal=int(q["raw_equal"]), size=r["extent"],
                          raw=q["raw_equal_bytes"], outside=q["non_relocation_bytes"],
                          controls=r["controls"])
            kinds.update(f["type"] for f in r["fields"])
    expected = {"append": (52, 27379), "drain": (52, 27861), "trim": (53, 28363),
                "pairs": (54, 30047), "profile": (63, 37951)}
    require((counts["fdes"], counts["size"]) == expected[label], "coverage changed")
    if label in ("trim", "pairs", "profile"):
        rows = {r["target"]: r for r in result["rows"]}
        require({x for x, r in rows.items() if "comparison" not in r} == LEAVES, "uncompared")
        for x, off, dest in ((m.START, 0x4b6, 0x3ed33f0), (0x3ed33f0, 0x16, 0x3d97890),
                             (0x3d97260, 0x37, GAP), (0x3d97260, 0xcc, GAP),
                             (GAP, 0x358, 0x3d3a760)):
            field, = [f for f in rows[x]["fields"] if f["offset"] == off]
            require(field["target"] == dest and field["linked"] == rows[dest]["linked"], "retain edge")
        require(counts["outside"] == {"trim": 26391, "pairs": 27951, "profile": 35427}[label],
                "non-relocation count")
        require({x for x, r in rows.items() if r.get("comparison", {}).get("raw_equal")} ==
                {0x45927a0}, "raw match set")
        require(len(result["data"]) == (100 if label == "profile" else 79), "data count")
    if label == "profile":
        extra = [rows[x] for x in PENDING]
        require(sum(r["extent"] for r in extra) == 7904 and
                sum(len(r["fields"]) for r in extra) == 107, "pending scope")
        for caller, offsets, fn in ((0x3ed2e10, [0x21], 0x3d96e50),
                                    (0x3d96e50, [0xe3, 0x2ac], removal.LOWER),
                                    (0x3d96e50, [0x12f, 0x2ef], removal.EXTRACT),
                                    (0x3d96e50, [0x187, 0x34a], 0x3d3a760),
                                    (0x3d96e50, [0x1bf, 0x35f], 0x392ffe0)):
            require([f["offset"] for f in rows[caller]["fields"] if f["target"] == fn and
                     f["linked"] == rows[fn]["linked"]] == offsets, "pending edge")
        root = result["pending"]
        print("expiry wrapper calls", hex(0x3be86a7), hex(root["site"]),
              "additional FDEs", len(extra), "pending routes", len(rows[0x3d96e50]["routes"]))
        details = [rows[x]["separate_placement"] for x in LEAVES]
        types = Counter(f["type"] for d in details for f in d["fields"])
        require(sum(len(d["uses"]) for d in details) == 61 and
                sum(d["size"] for d in details) == 20871, "leaf calls")
        print("profile leaves only, unqualified", sum(d["raw_equal_bytes"] for d in details),
              "raw of 20871,", sum(d["outside"] for d in details), "outside", sorted(types.items()))
    print("distinct matched", dict(counts), "field types", dict(kinds))
    print(len(result["data"]), "distinct target data addresses including caller")
    result.update(counts=counts, kinds=kinds)


if __name__ == "__main__":
    run()
