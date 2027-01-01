"""RE-009 #3910. Static checkpoint property data and unwind comparison."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
NAME = "RE-009-i3910-checkpoint-property-data"
REL = "research/work-items/" + NAME
INDEX = "research/data-windows.json"
SHARD = "research/data-windows/storage-checkpoint-property-data.json"
# Intervals that other packets registered first. They are replayed here and get no second window.
ELSEWHERE = {0x4344f8, 0x43a956, 0x44e31f, 0x4585c0, 0x47b310, 0x47b32f, 0x47b348, 0x6408910,
             0x6408928, 0x6408940, 0x6408958, 0x6408970, 0x6408998, 0x64089b0, 0x6408a30, 0x6408a48,
             0x6408a60, 0x6408a78}
P = ROOT / "research/work-items/RE-009-node115-rocksdb-checkpoint-properties"
sys.path.insert(0, str(P))
import verify_properties as v
from byte_progress import compare_data, digest, load_registry, require, unique_object
from fde_extents import eh_frame_records


def one(items):
    value, = items
    return value


def record(blob, offset):
    n, = struct.unpack_from("<I", blob, offset)
    b = blob[offset:offset+4+n]
    require(n > 0 and len(b) == 4+n, "record bounds")
    return b


def unwind(image, obj, key, row):
    frame = obj.data[".eh_frame"]
    off, = [i for i, k, a, (_, s, x) in obj.edges(".eh_frame")
            if s == key and (k, a, x) == (2, 0, 0)]
    src = record(frame, off-8)
    target = record(image.blob, image.offset(row["fde"]))
    cie_start = off-4-v.signed(src, 4)
    cie = record(frame, cie_start)
    dst_cie = record(image.blob, image.offset(row["cie"]))
    require(src[8:12] == bytes(4) and src[12:17] == target[12:17] and
            v.signed(src, 12) == row["end"]-row["start"], "extent and augmentation")
    size = src[16]
    lsda = b""
    if size:
        require(size == 4 and src[17:21] == bytes(4) and bool(row["lsda"]), "LSDA field")
        section = one(s for i, k, a, (_, s, x) in obj.edges(".eh_frame")
                      if (i, k, a, x) == (off+9, 2, 0, 0))
        lsda = obj.data[section]
        require(section.startswith(".gcc_except_table.") and not list(obj.edges(section)) and
                lsda and lsda == v.at(image, row["lsda"], len(lsda)), "LSDA bytes")
        require((19, 2, 0, "DW.ref.rust_eh_personality") in
                [(i-cie_start, k, a, sym) for i, k, a, (sym, _, _) in obj.edges(".eh_frame")],
                "personality relocation")
        require(cie[19:23] == bytes(4) and cie[:19]+cie[23:] == dst_cie[:19]+dst_cie[23:],
                "personality CIE")
        slot = row["cie"]+19+v.signed(dst_cie, 19)
        require(slot == 0x64efa28 and image.relative()[slot] == 0x5cad7b0, "personality slot")
    else:
        require(cie == dst_cie and row["lsda"] is None, "non-personality CIE")
    cut = 17+size
    def compatible(a, b):
        small, large = sorted([a, b], key=len)
        return large == small or large == small + bytes(4)
    require(compatible(src[cut:], target[cut:]), "CFI")
    require(not compatible(src[cut:]+b'\x01', target[cut:]), "non-NOP accepted")
    return dict(fde=hex(row["fde"]), cie=hex(row["cie"]), source_cie=cie.hex(),
                target_cie=dst_cie.hex(), source_fde=src.hex(), target_fde=target.hex(),
                padding_delta=len(target)-len(src), lsda=row["lsda"], lsda_hex=lsda.hex())


def compare(build):
    im = v.load_image()
    v.check(im)
    _, frames = eh_frame_records(im.blob, im.sections)
    doc = json.loads((P/"records.json").read_bytes())
    require(doc["target_sha256"] == v.SHA256, "target")
    refs = {r["start"]: r for r in doc["records"]}
    require(len(refs) == 28, "property closure")
    fdes = {a: one(f for f in frames if f["start"] == a) for a in refs}
    objects, external, funcs = [], {}, {}
    for p in sorted((build/"release/deps").glob("*.rcgu.o")):
        if ".node115_rocksdb_checkpoint-" not in p.name and ".checkpoint_properties." not in p.name:
            continue
        data = p.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        o = v.Object(data)
        objects.append(o)
        for label, s, x in o.labels:
            if label and not label.startswith(".") and s.startswith((".rodata", ".data")):
                external.setdefault(label, []).append((o, s, x))
            if s in o.functions and not x and label != s:
                funcs.setdefault(label, []).append((o, s))

    def resolve(o, ref):
        label, s, x = ref
        return (o, s, x) if s else one(external[label])

    slots = im.relative()
    dyn = {s: (k, a) for s, k, a, _ in im.relocations()}
    payload, windows, emitted = bytearray(), [], {}
    def emit(va, raw, label, dep=None, path=None, pointers=None):
        pointers = pointers or ({0: path} if path else {})
        if va in emitted:
            require(emitted[va] == (raw, pointers), "inconsistent sharing")
            return
        emitted[va] = raw, pointers
        rels = [dict(offset=i, width=8, kind=8, addend=a) for i, a in pointers.items()]
        actual = {s: val for s, val in dyn.items() if va-7 <= s < va+len(raw)}
        target = v.at(im, va, len(raw))
        require(actual == {va+i: (8, a) for i, a in pointers.items()} and
                all(slots[va+i] == a for i, a in pointers.items()), "dynamic pointer")
        require(compare_data(raw, target, rels, actual, va)["raw_equal"], "data comparison")
        try:
            compare_data(raw[:-1], target, rels, actual, va)
        except ValueError:
            pass
        else:
            raise ValueError("truncated data")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            try:
                stats = compare_data(bad, target, rels, actual, va)
            except ValueError:
                require(any(k <= i < k+8 for k in pointers), "mutation exception")
            else:
                require(not stats["raw_equal"], "data mutation")
        for j, field in enumerate(rels):
            moved = rels.copy()
            moved[j] = dict(field, addend=field["addend"]+1)
            for bad in [rels[:j]+rels[j+1:], moved]:
                try:
                    compare_data(raw, target, bad, actual, va)
                except ValueError:
                    continue
                raise ValueError("bad addend or missing slot")
        windows.append(dict(start=hex(va), size=len(raw), label=label,
                            section=".data.rel.ro" if pointers else ".rodata", dependency=dep,
                            source_offset=len(payload), sha256=digest(raw), relocations=rels))
        payload.extend(raw)

    # Four monomorphizations use one array of three fat pointers in the probe.
    users = []
    for o in objects:
        for s, (name, code, _) in o.functions.items():
            if "node115_rocksdb_checkpoint14checkpoint_evm17" not in name:
                continue
            off, table = one((n, t) for n, k, a, (_, t, x) in o.edges(s)
                             if k == 2 and a == -4 and not x and t and len(o.data[t]) == 48 and t.startswith(".data.rel.ro"))
            edges = list(o.edges(table))
            require(len(edges) == 3, "property table")
            users.append([len(code), off])
            for i, ((n, k, a, ref), (_, va, expected)) in enumerate(zip(edges, v.PROPS)):
                owner, key, pos = resolve(o, ref)
                length, = struct.unpack_from("<Q", o.data[table], n+8)
                raw = owner.data[key][pos:pos+length]
                require((n, k, a, raw) == (16*i, 1, 0, expected), "property literal")
                emit(va, raw, "Checkpoint property "+raw.decode())
    require(len(users) == 4, "property consumers")
    print("node115", v.SHA256)
    print("property array users (bytes, field)", sorted(users))

    # Use the earlier address hypotheses, but require the actual Rust object
    # edges and the contents of every referenced section before placement.
    results = []
    for va, r in refs.items():
        candidates = [(o, k) for o in objects for k, (name, b, _) in o.functions.items()
                      if v.stable(name) == r["symbol"] and digest(b) == r["source_body_sha256"]]
        require(bool(candidates), f"object missing at {va:#x}")
        o, s = candidates[0]
        name, raw, rels = o.functions[s]
        target = v.at(im, va, len(raw))
        require(fdes[va]["end"] == va+len(raw) and
                v.compare(raw, target, r["relocations"])["relocation_qualified"], "function")
        placed, fields = bytearray(raw), []
        for (off, k, add, ref), b, mask in zip(o.edges(s), r["bindings"], r["relocations"], strict=True):
            label, key, pos = ref
            require(mask == dict(offset=off, kind=k, addend=add) and
                    (off, v.stable(label)) == (b["offset"], b["symbol"]), "symbol or RELA")
            dest = int(b["destination"], 16)
            if k == 4:
                if label == "_Unwind_Resume":
                    slot = v.relative(im, dest, b"\xff\x25")
                    require(v.import_name(im, slot, True) == label, "resume")
                else:
                    children = [(o, key)] if key else funcs[label]
                    require(not pos and any(digest(c.functions[j][1]) == refs[dest]["source_body_sha256"]
                                            for c, j in children), "direct child")
            elif k == 9:
                if dest in v.IMPORTS:
                    require(v.import_name(im, dest) == label == v.IMPORTS[dest], "import")
                else:
                    callee, hint = v.GOT[dest]
                    require(slots[dest] == callee and hint in label, "GOT")
            else:
                require(k == 2, "unknown relocation")
                owner, key, index = resolve(o, ref)
                start = index + add + 4
                require(start >= 0, "interior offset")
                data = owner.data[key][start:]
                if dest in slots:
                    require(len(data) == 24 and data[:8] == bytes(8), "Location extent")
                    i, kind, a, ref2 = one(owner.edges(key))
                    leaf, section, offset = resolve(owner, ref2)
                    length, line, col = struct.unpack_from("<QII", data, 8)
                    path = leaf.data[section][offset+a:offset+a+length]
                    require((i, kind) == (start, 1) and len(path) == length, "path reference")
                    file = path.decode().split("/btree/")[-1]
                    require(file in ("node.rs", "navigate.rs"), "source path")
                    emit(slots[dest], path, "Rust alloc btree/"+file, "rust-alloc")
                    emit(dest, data, f"Checkpoint BTreeMap {file} {line}:{col}", "rust-alloc", slots[dest])
                else:
                    if key.startswith(".rodata.str"):
                        data = data.split(b"\0", 1)[0]+b"\0"
                    require(data.hex() == b["literal_hex"] and data == v.at(im, dest, len(data)), "literal")
                    if dest in (0x47b2d0, 0x47b2e9, 0x4585c0):
                        emit(dest, data, "BTreeMap "+data.decode(), "rust-alloc")
                    elif dest in (0x432965, 0x47b42b):
                        emit(dest, data, "RocksDB checkpoint "+("CString template" if dest == 0x432965
                             else "creation failure"), "vendored-crates")
            # destination includes interior offset (16 at 0x1697060+212).
            require(add == -4 or (va, off, add) == (0x1697060, 212, 12), "addend")
            base = dest - (add+4)
            struct.pack_into("<i", placed, off, base + add - va - off)
            fields.append([off, k, add, hex(base)])
        require(placed == target, "placed bytes")
        for off, *_ in fields:
            corrupt = placed.copy()
            corrupt[off] ^= 1
            require(corrupt != target, "field corruption")
        results.append(dict(start=hex(va), end=hex(va+len(raw)), raw=raw.hex(),
                            placed_sha256=digest(placed), fields=fields, object_candidates=len(candidates),
                            equal=sum(x == y for x, y in zip(raw, target)),
                            unwind=unwind(im, o, s, fdes[va])))
    # The two database directories and Core share the same LazyLock pair.
    require(slots[0x64e0918] == 0x64f06c0 and slots[0x64f06c0] == 0x17785f0 and
            v.at(im, 0x64f06c0, 88) == bytes(80)+struct.pack("<Q", 3) and
            im.exact_fde(0x17785f0)[1] == 0x177876f and
            v.at(im, 0x1778618, 9).hex() == "4989e74c89ff4889de" and
            slots[v.relative(im, 0x1778621, b"\xff\x15")] == 0x17780c0 and
            v.at(im, 0x17786b0, 18).hex() == "0f100424410f114618488b4c241049894e28",
            "static configuration home field")
    for entry in (0x16928b0, 0x16929b0):
        require(im.exact_fde(entry)[1] == entry+254 and
                v.relative(im, entry+14, b"\x4c\x8b\x35") == 0x64e0918 and
                v.at(im, entry+21, 4).hex() == "418b4650" and
                v.at(im, entry+33, 4).hex() == "4983c618", "directory layout")
    once = v.Object((build/"once.o").read_bytes())
    home = one(k for k, f in once.functions.items() if f[0] == "home")
    (h, ht, ha, (_, table, x)), (l, lt, la, (_, loc, y)), call = list(once.edges(home))
    require((h, ht, ha, x, l, lt, la, y) == (40, 2, -4, 0, 47, 2, -4, 0) and
            call[:3] == (69, 9, -4) and "Once4call" in call[3][0], "LazyLock entry")
    for pc in (0x1692969, 0x1692a69, 0x4e341ef, 0x57c45a0, 0x5a00a30):
        require(v.relative(im, pc, b"\x48\x8d\x0d") == 0x6408970 and
                v.relative(im, pc+7, b"\x4c\x8d\x05") == 0x6408998, "Once table xref")
    for pc in (0x1692981, 0x1692a81, 0x4e34207):
        require(v.relative(im, pc, b"\xff\x15") == 0x64df9f0 and slots[0x64df9f0] == 0x5c87d50,
                "Once call")

    def once_location(key, va, col):
        i, kind, add, (_, section, pos) = one(once.edges(key))
        raw = once.data[key]
        require((i, kind, add) == (0, 1, 0) and struct.unpack("<QQII", raw) == (0, 76, 219, col),
                "Once location")
        path = once.data[section][pos:pos+76]
        require(path.endswith(b"/library/std/src/sync/once.rs"), "Once source")
        emit(0x44e31f, path, "Rust std sync/once.rs", "rust-std")
        emit(va, raw, f"DB static configuration Once 219:{col}", "rust-std", 0x44e31f)

    once_location(loc, 0x6408998, 20)
    methods = {24: 0x1692c30, 32: 0x1692b80}
    require(len(once.data[table]) == 40 and len(list(once.edges(table))) == 2, "Once vtable")
    require([slots[0x6408970+i] for i in methods] != list(reversed(methods.values())),
            "reversed methods")
    callbacks = []
    for (i, kind, a, (_, s, x)), (field, va) in zip(once.edges(table), methods.items(), strict=True):
        name, raw, rels = once.functions[s]
        role = "vtable.shim" if field == 24 else "call_once_force"
        require((i, kind, a, x) == (field, 1, 0, 0) and role in name and
                im.exact_fde(va)[1] == va+len(raw) and len(raw) == 102, "Once method")
        targets = [0x64089b0, 0x64df830, 0x64dffd0]
        placed = bytearray(raw)
        require(list(rels) == [(86, 2, -4), (92, 9, -4), (98, 9, -4)], "Once fields")
        for (n, _, add, (sym, key, _)), dest in zip(once.edges(s), targets, strict=True):
            if n == 86:
                once_location(key, dest, 49)
            else:
                callee, hint = (0x1680c10, "unwrap_failed") if n == 92 else (0x5c9d1a0, "panic_poisoned")
                require(slots[dest] == callee and hint in sym, "Once failure")
            struct.pack_into("<i", placed, n, dest+add-va-n)
        target = v.at(im, va, len(raw))
        require(placed == target, "Once placement")
        callbacks.append(dict(start=hex(va), role=role, raw=raw.hex(), placed=placed.hex(),
                              fields=list(rels), destinations=targets,
                              equal=sum(x == y for x, y in zip(raw, target))))
    require(callbacks[0]["raw"] == callbacks[1]["raw"] and
            callbacks[0]["placed"] != callbacks[1]["placed"], "Once twins")
    emit(0x6408970, once.data[table], "DB static configuration Once vtable", "rust-std",
         pointers=methods)
    print("Once callbacks", [(c["start"], c["equal"]) for c in callbacks])
    directory = []
    for name, va, leaf in [("fast_dir", 0x16928b0, 0x4401ce), ("slow_dir", 0x16929b0, 0x43dde9)]:
        key = one(k for k in once.functions if name in k)
        _, raw, _ = once.functions[key]
        placed, fields = bytearray(raw), []
        table_refs = {188: (table, 0x6408970), 195: (loc, 0x6408998)}
        for off, k, a, (label, section, start) in once.edges(key):
            require(a == -4, "directory addend")
            if k == 9:
                dest, endpoint, hint = {
                    17: (0x64e0918, 0x64f06c0, "STATIC_CONFIG"),
                    64: (0x64df6e8, 0x141e3a0, "format_inner"),
                    133: (0x64df4a0, 0x635de30, "_rjem_sdallocx"),
                    211: (0x64df9f0, 0x5c87d50, "Once4call"),
                    242: (0x64df4a0, 0x635de30, "_rjem_sdallocx"),
                }[off]
                require(slots[dest] == endpoint and hint in label, "directory GOT")
            elif k == 4:
                require(off == 250 and label == "_Unwind_Resume", "directory cleanup")
                dest = 0x63f0a50
            else:
                require(k == 2, "directory PC32")
                if off in table_refs:
                    expected, dest = table_refs[off]
                    require(expected == section and not start, "shared Once reference")
                elif off == 45:
                    dest = 0x1692890
                    require("Display" in section and "String" in section and not start, "formatter")
                else:
                    dest = {57: 0x44d722, 97: leaf}[off]
                    text = once.data[section][start:].split(b"\0", 1)[0] + b"\0"
                    require(len(text) == (20 if off == 57 else 19) and
                            v.at(im, dest, len(text)) == text, "directory format")
            struct.pack_into("<i", placed, off, dest+a-va-off)
            fields.append([off, k, a, hex(dest)])
        row = one(f for f in frames if f["start"] == va)
        target = v.at(im, va, row["end"]-va)
        require(len(fields) == 11 and placed == target, "directory placement")
        directory.append(dict(start=hex(va), raw=raw.hex(), placed=placed.hex(), fields=fields,
                              equal=sum(x == y for x, y in zip(raw, target)),
                              unwind=unwind(im, once, key, row)))
    require(directory[0]["raw"] == directory[1]["raw"] and
            directory[0]["placed"] != directory[1]["placed"], "directory twins")
    print("directories (VA, raw equal, padding delta)", [(d["start"], d["equal"],
          d["unwind"]["padding_delta"]) for d in directory])
    totals = [r["unwind"] for r in results]
    print("text controls", len(results), "bytes", sum(len(r["raw"])//2 for r in results),
          "raw equal", sum(r["equal"] for r in results), "fields", sum(len(r["fields"]) for r in results))
    print("target minus source CFI padding", [(r["start"], r["unwind"]["padding_delta"])
          for r in results if r["unwind"]["padding_delta"]])
    print("LSDA", sum(bool(u["lsda"]) for u in totals), "bytes", sum(len(u["lsda_hex"])//2 for u in totals))
    print("data windows", len(windows), "bytes", len(payload), digest(payload))
    require(len(windows) == 22 and len(payload) == 794, "window count")
    print("rejected data flips", len(payload), "truncations", len(windows),
          "omitted and shifted RELATIVE slots", sum(len(w["relocations"]) for w in windows))
    return dict(target_sha256=v.SHA256, windows=windows, callbacks=callbacks, directory=directory,
                text=results, array_users=sorted(users)), payload


# Storage adaptation of RE-005-node115-serialization-fork-cgu-data/register.py.
def register(doc, blob, write):
    rows = []
    for i, w in enumerate(doc["windows"]):
        start = int(w["start"], 16)
        body = blob[w["source_offset"]:w["source_offset"] + w["size"]]
        row = dict(id=f"node115-storage-property-{start:x}", target="node115", component="storage")
        if w["dependency"]:
            row["dependency"] = w["dependency"]
        row.update(label=w["label"], section=w["section"], address=start, size=w["size"],
                   target_body_sha256=w["sha256"],
                   source=dict(path=REL + "/data.bin", encoding="binary", offset=w["source_offset"],
                               length=w["size"], body_sha256=digest(body)),
                   source_kind=("rustc 1.95.0 LazyLock directory probe, RELATIVE slots validated"
                                if w["dependency"] == "rust-std" else
                                "rustc 1.95.0 ThinLTO checkpoint property objects, RELATIVE slots validated"),
                   boundary_basis="Rust Location records and literals bounded by sections, string lengths and object references",
                   evidence=REL + "/windows.json",
                   relocations=dict(path=REL + "/windows.json", pointer=["windows", i, "relocations"])
                   if w["relocations"] else None)
        rows.append(row)
    rows = [r for r in rows if r["address"] not in ELSEWHERE]
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=unique_object)
    require(index["targets"]["node115"]["sha256"] == v.SHA256, "target identity")
    payloads = {"windows.json": (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode(), "data.bin": bytes(blob)}
    if write:
        for w in load_registry(ROOT, INDEX)["data_windows"]:
            if w["evidence"] != REL + "/windows.json":
                require(all(w["address"]+w["size"] <= r["address"] or
                            r["address"]+r["size"] <= w["address"] for r in rows), "registered interval")
        for name, content in payloads.items():
            (HERE / name).write_bytes(content)
            index["evidence_sha256"][REL + "/" + name] = digest(content)
        (ROOT / SHARD).write_text(json.dumps(shard, separators=(",", ":"), sort_keys=True) + "\n")
        if SHARD not in index["shards"]:
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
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
