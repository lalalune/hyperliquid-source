"""RE-009 #3910. Bind DB route and checkpoint data to their actual Rust consumers."""
import argparse
import json
import re
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
import verify as guards
from byte_progress import compare_data, digest, load_registry, require, unique_object

REL = HERE.relative_to(ROOT).as_posix()
INDEX = "research/data-windows.json"
SHARD = "research/data-windows/storage-routing-data.json"
# Intervals that other packets registered first. They are replayed here and get no second window.
ELSEWHERE = {0x6408be8, 0x6408c30, 0x6408c18}
SHARED = {4: 0x4513c0, 25: 0x452820, 26: 0x456bf0}


def stable(text):
    """Drop the compiler's per-build symbol suffixes, which follow unrelated edits of node115-db."""
    text = re.sub(r"\.llvm\.\d+(\.\d+\.rel)?", ".llvm", text)
    return re.sub(r"Lanon\.[0-9a-f]{32}\.\d+", "Lanon", text)


def one(items):
    value, = items
    return value


def bound_section(obj, section, offset):
    kind, add, (_, key, start) = one((k, a, r) for o, k, a, r in obj.edges(section) if o == offset)
    require((kind, add, start) == (2, -4, 0) and key in obj.data, "table reference")
    return key


def entries(obj, section, widths, stride):
    edges = list(obj.edges(section))
    require(len(edges) == len(widths) and obj.data[section] == bytes(stride * len(edges)), "table extent")
    for i, (off, kind, add, (_, key, start)) in enumerate(edges):
        require((off, kind, add) == (stride*i, 1 if stride == 8 else 2, 0 if stride == 8 else off),
                "absolute or relative table operand")
        leaf = obj.data[key][start:start+widths[i]]
        require(len(leaf) == widths[i], "short literal")
        yield leaf


def compare(build):
    image = guards.load_image()
    deps = build / "release/deps"
    doc, source = guards.verify(deps, image)
    require(guards.routes(image) == (guards.HERE / "routes.tsv").read_text(encoding="utf-8"), "six router paths")
    objects = []
    for p in sorted(deps.glob("storage_guards-*.o")):
        b = p.read_bytes()
        if b.startswith(b"\x7fELF"):
            objects.append(guards.Object(b))
    dyn = {}
    for slot, kind, add, sym in image.relocations():
        require(slot not in dyn and (kind != 8 or sym == 0), "dynamic slot")
        dyn[slot] = (kind, add)

    def read(a, n):
        return bytes(guards.at(image, a, n))

    def code(va):
        r = one(r for r in doc["records"] if r["start"] == va)
        require(r["comparison"]["relocation_qualified"], "function comparison")
        return r

    def consumer(va):
        r = code(va)
        obj, sec = one((o, s) for o in objects for s, f in o.functions.items() if f[0] == r["symbol"])
        require(digest(obj.data[sec]) == r["source_body_sha256"], "consumer identity")
        return obj, sec, {b["offset"]: int(b["destination"], 16) for b in r["bindings"]}

    windows, pointers, linked, tables = [], [], bytearray(), []
    flips = 0

    def emit(address, data, label, dependency=None, slots=None):
        nonlocal flips
        target = read(address, len(data))
        rels = [dict(offset=o, width=8, kind=8, addend=a) for o, a in (slots or {}).items()]
        actual = {s: v for s, v in dyn.items() if address-7 <= s < address+len(data)}
        def matches(rows):
            return actual == {address+r["offset"]: (8, r["addend"]) for r in rows}
        require(matches(rels), "dynamic coverage")
        require(data == target and len(data) > 0, label)
        for j, r in enumerate(rels):
            require(data[r["offset"]:r["offset"]+8] == bytes(8), "unrelocated pointer")
            altered = rels.copy()
            altered[j] = dict(r, addend=r["addend"]+1)
            require(not matches(altered) and not matches(rels[:j]+rels[j+1:]), "shifted or missing slot")
        if len(rels)*8 == len(data):
            pointers.append(dict(address=hex(address), label=label, raw=data.hex(), relocations=rels))
            return
        try:
            compare_data(data[:-1], target, rels, actual, address)
        except ValueError:
            pass
        else:
            raise ValueError("accepted truncated table")
        metrics = compare_data(data, target, rels, actual, address)
        require(metrics["raw_equal"], "unmasked bytes")
        for i in range(len(data)):
            bad = bytearray(data)
            bad[i] ^= 1
            try:
                result = compare_data(bad, target, rels, actual, address)
            except ValueError:
                require(any(r["offset"] <= i < r["offset"]+8 for r in rels), "unexpected exception")
            else:
                require(not result["raw_equal"], "accepted mutation")
            flips += 1
        windows.append(dict(start=hex(address), size=len(data), source_offset=len(linked),
                            section=".data.rel.ro" if slots else ".rodata", label=label,
                            dependency=dependency, sha256=digest(target), relocations=rels))
        linked.extend(data)

    # Follow all five marker tables, including the back-edge from Write::write_fmt.
    obj, sec, refs = consumer(guards.MARKER)
    marker = {off: bound_section(obj, sec, off) for off in (71, 90, 101, 296, 303)}
    require([refs[i] for i in marker] == [0x6408be8, 0x6408c50, 0x47b450, 0x6408c30, 0x6408c18],
            "checkpoint operands")
    methods = {0: 0x1696d90, 24: 0x1696aa0, 32: 0x1696990, 40: 0x1696d70}
    for off, slots, label, dep in [(71, methods, "String as fmt::Write", "rust-alloc"),
                                   (296, {24: 0x1696970}, "fmt::Error as Debug", "rust-core")]:
        key = marker[off]
        require([o for o, _, _, _ in obj.edges(key)] == list(slots), "vtable extent")
        for o, k, a, (name, section, pos) in obj.edges(key):
            require((k, a, pos) == (1, 0, 0) and
                    code(slots[o])["symbol"] == (obj.functions[section][0] if section else name),
                    "vtable function")
        emit(refs[off], obj.data[key], label, dep, slots)
    require(code(methods[40])["bindings"][0]["destination"] == hex(refs[71]), "vtable cycle")
    loc = marker[303]
    off, k, a, (_, s, pos) = one(obj.edges(loc))
    n, line, col = struct.unpack_from("<QII", obj.data[loc], 8)
    require((off, k, line, col) == (0, 1, 2916, 14) and
            obj.data[s][pos+a:pos+a+n] == read(0x4313e9, n), "String location")
    emit(refs[303], obj.data[loc], "String formatting error Location", "rust-alloc", {0: 0x4313e9})
    lengths = obj.data[marker[101]]
    names = list(entries(obj, marker[90], struct.unpack("<3Q", lengths), 8))
    addresses = [0x4595c0, 0x47b428, 0x459a58]
    require(names == list(guards.NAMES) == [read(a, len(b)) for a, b in zip(addresses, names)], "shard names")
    emit(refs[90], obj.data[marker[90]], "RocksDbShard name pointers",
         slots={8*i: a for i, a in enumerate(addresses)})
    emit(refs[101], lengths, "RocksDbShard name lengths")

    # The writer passes a distinct dyn Debug table to unwrap_failed at two sites.
    require(image.exact_fde(0x1692ca0)[1] == 0x1692fe9, "writer FDE")
    for pc, location, line, col in [(0x1692ee0, 0x64089c8, 62, 41), (0x1692f0c, 0x64089f8, 68, 14)]:
        require(guards.relative(image, pc-7, b"\x48\x8d\x3d") == 0x47b363 and
                guards.relative(image, pc, b"\x48\x8d\x0d") == 0x6408a10 and
                guards.relative(image, pc+7, b"\x4c\x8d\x05") == location and
                image.location(location, image.relative()) == ("db/src/db_hub.rs", line, col) and
                read(pc+14, 10) == bytes.fromhex("488d542408be2b000000") and
                guards.relative(image, pc+24, b"\xff\x15") == 0x64df6a0, "writer unwrap")
    writer = [guards.Object(p.read_bytes()) for p in sorted(build.glob("writer.*rcgu.o"))
              if p.name.startswith(("writer.unwrap.", "writer.libanyhow."))]
    user, caller = one((o, k) for o in writer for k in o.functions if "10checkpoint" in k)
    vt = bound_section(user, caller, 31)
    msg = bound_section(user, caller, 24)
    require(user.data[msg] == read(0x47b363, 43) and
            any("unwrap_failed" in r[0] for _, _, _, r in user.edges(caller)), "unwrap message")
    (off, k, a, (_, drop, x)), (off2, k2, a2, (debug, _, y)) = list(user.edges(vt))
    require((off, k, a, x, off2, k2, a2, y) == (0, 1, 0, 0, 24, 1, 0, 0) and
            "drop_in_place" in drop and "anyhow..Error" in drop and "Debug" in debug, "anyhow methods")
    dbg, ds = one((o, s) for o in writer for s, f in o.functions.items() if f[0] == debug)
    require(not list(user.edges(drop)), "unexpected drop relocation")
    offset, kind, add, (inner, _, _) = one(dbg.edges(ds))
    require((offset, kind, add) == (5, 9, -4) and "ErrorImpl" in inner and "5debug" in inner and
            guards.relative(image, 0x1457043, b"\xff\x25") == 0x64dfc18 and
            image.relative()[0x64dfc18] == 0x14566a0, "anyhow debug tail")
    inner_obj, inner_sec = one((o, s) for o in writer for s, f in o.functions.items() if f[0] == inner)
    writer_controls = []
    for va, o, s in [(0x1693220, user, drop), (0x1457040, dbg, ds), (0x14566a0, inner_obj, inner_sec)]:
        name, body, rels = o.functions[s]
        target = read(va, image.exact_fde(va)[1]-va)
        masks = [dict(offset=i, kind=k, addend=a) for i, k, a in rels]
        stats = guards.compare(body, target, masks)
        require(stats["relocation_qualified"], "anyhow method text")
        writer_controls.append(dict(start=va, end=va+len(body), symbol=name, raw=body.hex(),
                                    source_size=len(body), target_hex=target.hex(),
                                    relocations=masks, comparison=stats))
    expected_frees = [0x1e3, 0x36b, 0x384, 0x425]
    require([i for i, k, a, (label, _, _) in inner_obj.edges(inner_sec)
             if (k, a, label) == (9, -4, "_rjem_sdallocx")] == expected_frees, "sized free offsets")
    for i in expected_frees:
        require(guards.relative(image, 0x14566a0+i-2, b"\xff\x15") == 0x64df4a0, "sized free GOT")
    emit(0x6408a10, user.data[vt], "Checkpoint anyhow::Error as Debug", "vendored-crates",
         {0: 0x1693220, 24: 0x1457040})

    pref = guards.Object((build / "prefix.o").read_bytes())
    absolute = one(k for k in pref.data if k.startswith(".data.rel.ro.") and "PREFIXES" in k)
    select = one(k for k in pref.functions if "6select" in k)
    switch = bound_section(pref, select, 7)
    parts = list(entries(pref, absolute, [2]*29, 8))
    require(parts == list(entries(pref, switch, [2]*29, 4)) and len(set(parts)) == 29, "prefix order")
    routes = [r.split("\t") for r in guards.routes(image).splitlines()]
    require(parts == [row[2].encode() for row in routes], "prefix content")

    for group, (va, pool, base, prefix_va) in enumerate([
            (0x3d5ca00, 0x7bd5b5, 0x7bd4ed, 0x6479df0),
            (0x57e9350, 0x936340, 0x936108, 0x64b1038)]):
        routers = guards.ROUTERS[3*group:3*group+3]
        for router in routers:
            require(guards.relative(image, router+0xd9, b"\x48\x8d\x05") == prefix_va and
                    read(router+0xe0, 9) == bytes.fromhex("4e8b24f8bf02000000"), "prefix indexing")
        emit(prefix_va, pref.data[absolute], "DbKind prefix pointers", slots={8*i:base+2*i for i in range(29)})
        emit(base, b"".join(parts), "DbKind two-byte prefix literals")
        obj, sec, refs = consumer(va)
        lens = obj.data[bound_section(obj, sec, 6)]
        ptrs = bound_section(obj, sec, 17)
        names = list(entries(obj, ptrs, struct.unpack("<29Q", lens), 4))
        require(names == [row[1].encode() for row in routes], "name order")
        run, cells, dests = bytearray(), bytearray(), []
        for i, name in enumerate(names):
            dest = SHARED.get(i, pool+len(run))
            if i not in SHARED:
                run.extend(name)
            elif group == 0:
                emit(dest, name, "DbKind shared name " + name.decode())
            dests.append(hex(dest))
            # PC32 S + A - P. The object addend is the cell offset.
            cells.extend(struct.pack("<i", dest-refs[17]))
        require(len(run) == 379 and read(refs[17], 116) != obj.data[ptrs], "placement required")
        emit(pool, run, "DbKind local name literals")
        emit(refs[6], lens, "DbKind Debug name lengths")
        emit(refs[17], cells, "DbKind Debug name offsets after PC32 placement")
        tables.append(dict(consumer=hex(va), routers=list(map(hex, routers)), base=hex(refs[17]),
                           input=obj.data[ptrs].hex(), targets=dests, placed=cells.hex()))
    for a, b in (tables, tables[::-1]):
        require(bytes.fromhex(a["placed"]) != read(int(b["base"], 16), 116), "interchanged Debug tables")
    require(sum(x == y for x, y in zip(*(t["targets"] for t in tables))) == 3, "shared names")
    controls = [guards.MARKER, *guards.KIND_DEBUG, *methods.values(), 0x1696970]
    raw = bytes.fromhex(source)
    comparisons = writer_controls
    for va in controls:
        r = code(va)
        start = r["source_offset"]
        comparisons.append(dict(r, raw=raw[start:start+r["source_size"]].hex()))
    print("node115", guards.SHA256)
    print("qualified text controls", len(comparisons), sum(r["source_size"] for r in comparisons), "bytes")
    print("data windows", len(windows), "raw equal", len(linked), "bytes", digest(linked))
    print("checked only", len(pointers), "pointer arrays", sum(len(r["relocations"]) for r in pointers), "slots")
    print("byte flips rejected", flips, "truncations", len(windows), "swapped Debug tables", len(tables))
    print("shifted and omitted slots rejected", sum(len(r["relocations"]) for r in windows + pointers))
    return dict(target_sha256=guards.SHA256, windows=windows, pointers=pointers,
                relative_tables=tables, text_controls=comparisons), linked


# Storage adaptation of RE-005-node115-serialization-fork-cgu-data/register.py.
def register(doc, blob, write):
    rows = []
    for i, w in enumerate(doc["windows"]):
        start = int(w["start"], 16)
        body = blob[w["source_offset"]:w["source_offset"] + w["size"]]
        row = dict(id=f"node115-storage-routing-{start:x}", target="node115", component="storage")
        if w["dependency"]:
            row["dependency"] = w["dependency"]
        row.update(label=w["label"], section=w["section"], address=start, size=w["size"],
                   target_body_sha256=w["sha256"],
                   source=dict(path=REL + "/data.bin", encoding="binary", offset=w["source_offset"],
                               length=w["size"], body_sha256=digest(body)),
                   source_kind="rustc 1.95.0 shard-guards and prefix objects, PC32 at #115 VAs, RELATIVE slots validated",
                   boundary_basis="Rust input tables and referenced literal runs bounded by lengths and relocation counts",
                   evidence=REL + "/windows.json",
                   relocations=dict(path=REL + "/windows.json", pointer=["windows", i, "relocations"])
                   if w["relocations"] else None)
        rows.append(row)
    rows = [r for r in rows if r["address"] not in ELSEWHERE]
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=unique_object)
    require(index["targets"]["node115"]["sha256"] == guards.SHA256, "target identity")
    payloads = {"windows.json": stable(json.dumps(doc, indent=1) + "\n").encode(), "data.bin": bytes(blob)}
    if write:
        for w in load_registry(ROOT, INDEX)["data_windows"]:
            if w["evidence"] != REL + "/windows.json":
                require(all(w["address"]+w["size"] <= r["address"] or
                            r["address"]+r["size"] <= w["address"] for r in rows), "registered interval")
        for name, content in payloads.items():
            (HERE / name).write_bytes(content)
            index["evidence_sha256"][REL + "/" + name] = digest(content)
        (ROOT / SHARD).write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
        if SHARD not in index["shards"]:
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    for name, content in payloads.items():
        require((HERE / name).read_bytes() == content and
                index["evidence_sha256"][REL + "/" + name] == digest(content), name)
    require(SHARD in index["shards"] and load_registry(ROOT, SHARD) == shard, "shard replay")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    register(*compare(args.build), args.register)
