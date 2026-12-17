"""RE-009. Check #115 shard ownership from the two constructors to the last strong drop."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import (Object, SHA256, at, compare, import_name, load_image,
                    relative, require, sha, signed)

CORE, EVM = 0x4e33ef0, 0x38b3ad0
DIR, DB = 0x1697d00, 0x1697b60
SLOTS = {
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df490: (0x141e251, "handle_alloc_error"),
    0x64df498: (0x141e264, "handle_error"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"),
    0x64df730: (0x1680e60, "5panic"),
    0x64df830: (0x1680c10, "unwrap_failed"),
    0x64df9f0: (0x5c87d50, "Once4call"),
    0x64e10a0: (0x1570bf0, "Singleton$u20$as"),
    0x64e20f0: (DB, "drop_slow"),
    0x64e2100: (DIR, "drop_slow"),
    0x64e0930: (0x5c9c810, "metadata"),
    0x64e0928: (0x1500a60, "is_dir"),
    0x64e0938: (0x5cab560, "next_back"),
    0x64e09b0: (0x5c8e8c0, "as_path"),
    0x64dfca8: (0x16815e0, "from_utf8"),
    0x64e0940: (0x5c8f4c0, "create"),
    0x64e0028: (0x15020f0, "ensure_dirs"),
}
IMPORTS = {0x64df508: "memcpy", 0x64df568: "memmove"}


def validate(image):
    rel = image.relative()
    for slot, (addr, _) in SLOTS.items():
        require(rel[slot] == addr, f"slot {slot:#x}")
    for slot, name in IMPORTS.items():
        require(import_name(image, slot) == name, "import")
    for field in (0x649d948, 0x646e338):
        require(image.location(field, rel) == ("db/src/db_hub.rs", 25, 38), "constructor unwrap")
    for site, addr in [
        (0x4e3401d, 0x5165970), (0x5165983, 0x5b77f30), (0x5b77fcf, 0x543e5b0),
        (0x543e63e, 0x57c6530), (0x57c65df, 0x5a007c0), (0x4e3411a, 0x524daa0),
        (0x4e3422f, 0x524ea80), (0x4e34271, 0x4e523b0), (0x4e3428c, 0x4e521d0),
        (0x38b3be9, 0x37befd0), (0x37bf00c, 0x4524660), (0x452470c, 0x44699c0),
        (0x38b3ca3, 0x3577e30), (0x38b3dac, 0x38fe5f0), (0x38b3e7e, 0x4375ed0),
        (0x38b3ed4, 0x38ecc10), (0x38b3ef1, 0x38eee10), (0x38b3f00, 0x3d844e0),
        (0x38b3f2f, 0x38ea850), (0x5165a25, 0x4ce0120), (0x5165a86, 0x53ea0e0),
        (0x5165aba, 0x51b2290), (0x15021b5, 0x1500b90),
    ]:
        require(relative(image, site, b"\xe8") == addr, f"call {site:#x}")
    for site, slot in [(0x4e33fdc, 0x64e0028), (0x38b3b70, 0x64e0028),
                       (0x150212e, 0x64e0938), (0x1502142, 0x64e09b0),
                       (0x1502153, 0x64dfca8), (0x1502178, 0x64e0928),
                       (0x150219a, 0x64e0940), (0x1500a7d, 0x64e0930),
                       (0x1500af2, 0x64e0930), (0x25d3f95, 0x64e0928),
                       (0x5a65194, 0x64e0928)]:
        require(relative(image, site, b"\xff\x15") == slot, f"indirect {site:#x}")
    for site, op, text in [(0x4e33f70, "488d15", b"\xc0\x18/hyperliquid_data/db_hub\0"),
                           (0x4e33fab, "488d15", b"\xc0\0"), (0x38b3b3f, "488d15", b"\xc0\0"),
                           (0x1500bc1, "488d3d", b"\x0censure_dirs \xc0\x02: \xc0\0")]:
        dest = relative(image, site, bytes.fromhex(op))
        require(at(image, dest, len(text)) == text, "format data")
    for start, data in [(CORE, "66c74424480001"), (EVM, "c684248800000002"),
                        (0x57c6530, "4c8b64f808f049ff0424"), (0x4524660, "4c8b64f808f049ff0424")]:
        require(at(image, start, 287).count(bytes.fromhex(data)) == 1, "shard/owner")
    for addr in (0x57c6530, 0x4524660):
        require(at(image, addr+17, 4) == b"\x48\x8b\x46\x18", "map displacement")
    for addr, token in [(0x524daa0, DIR), (0x524ea80, DB), (0x38eee10, DB)]:
        require(rel[addr+0x76+signed(at(image, addr+0x72, 4))] == token, "map Arc type")
    for addr in (0x64b0a78, 0x646e320):
        require(image.location(addr, rel) == ("db/src/owned_db_home.rs", 72, 37), "shard indexing")


def build(image, deps):
    validate(image)
    binary = deps.parent / "hub-ownership"
    prefix, = [f.name for f in deps.glob("hub_ownership-*") if f.samefile(binary)]
    exports = {}
    for file in sorted(deps.glob(prefix+".*.o")):
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name, _, _) in obj.functions.items():
            exports[name] = obj, sec
        for name, sec, value in obj.labels:
            if sec in obj.functions and not value and name != sec:
                exports[name] = obj, sec

    def symbol(source):
        obj, sec = source
        return obj.functions[sec][0]

    def unique(pairs, tag):
        hits = [pair for pair in pairs if tag in symbol(pair)]
        require(len(hits) == 1, f"{tag}: {len(hits)} hits")
        return hits[0]

    def children(source):
        obj, sec = source
        result = []
        for _, _, _, (name, key, pos) in obj.edges(sec):
            child = (obj, key) if key else exports.get(name)
            if child and child[1] in child[0].functions:
                require(pos == 0, "interior callee")
                if child not in result:
                    result.append(child)
        return result

    def child(source, tag):
        return unique(children(source), tag)

    rows, bodies = {}, bytearray()
    direct = {
        0x1697a60: "Singleton", 0x1500b90: "ensure_dirs", 0x150c590: "Error",
        0x524daa0: "BTreeMap", 0x524ea80: "BTreeMap", 0x51db260: "dying_next",
        0x3907b70: "dying_next", 0x51be350: "DropGuard", 0x38f3ad0: "DropGuard",
        0x51bd2a0: "DropGuard", 0x543e5b0: "fold", 0x57c6530: "4open", 0x4524660: "4open",
        0x563bed0: "Database", 0x38fbf60: "Database", 0x5b0e430: "Database",
        0x3d617d0: "IntoIter", 0x59d27d0: "IntoIter", 0x34a4f00: "Option",
        0x4c2b070: "Option", 0x34a8c00: "Dedup", 0x4c2ebd0: "Dedup",
        0x63f0a50: "_Unwind_Resume",
    }

    def pair(va, source, role):
        obj, sec = source
        name, code, rels = obj.functions[sec]
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        result = compare(code, target, masks) if len(target) == len(code) else None
        matched = result and result["relocation_qualified"]
        edges = []
        for off, kind, add, (label, key, pos) in obj.edges(sec):
            edge = dict(offset=off, symbol=label)
            edges.append(edge)
            if not matched:
                continue
            require(kind in (2, 4, 9) and add in (-4, 20), "operand type")
            addr = va + off + 4 + signed(target, off)
            edge["destination"] = hex(addr)
            if kind == 9:
                if addr in IMPORTS:
                    require(label == IMPORTS[addr], "import name")
                    continue
                callee, tag = SLOTS[addr]
                require(tag in label, f"{tag} vs {label}")
                edge["resolved"] = hex(callee)
                if callee in (DB, DIR):
                    require(label == symbol(arc[callee]), "wrong reference-counted type")
            elif kind == 4:
                require(direct[addr] in label, f"direct {addr:#x} {label}")
            elif addr in (0x64f01d8, 0x64f01c0):
                require("BUILD_MODE" in label and addr-4-add == 0x64f01c0, "build mode")
            elif addr in (0x63fe250, 0x63fe278):
                require("anon" in label, "Once data")
            else:
                raw = obj.data[key][pos+add+4:]
                if key.startswith(".data.rel.ro"):
                    require(len(raw) == 24 and raw[8:] == at(image, addr+8, 16), "panic fields")
                    location = image.location(addr, image.relative())
                    ptr, = list(obj.edges(key))
                    _, path, start = ptr[3]
                    require(location[0].encode() in obj.data[path][start+ptr[2]:][:100], "panic path")
                    edge["location"] = location
                else:
                    require(raw and raw == at(image, addr, len(raw)), "literal")
                    edge["literal_hex"] = raw.hex()
        if matched:
            changed = bytearray(code)
            changed[0] ^= 1
            require(not compare(changed, target, masks)["relocation_qualified"], "modified entry")
        rows[va] = dict(start=va, end=end, role=role, symbol=name, source_size=len(code),
                        target_hex=target.hex(), source_offset=len(bodies), source_body_sha256=sha(code),
                        target_body_sha256=sha(target), relocations=masks, bindings=edges, comparison=result)
        bodies.extend(code)
        return source

    core, = [source for symbol_name, source in exports.items()
             if "9build_hub17" in symbol_name and any("CoreHome" in symbol(s) for s in children(source))]
    evm, = [source for symbol_name, source in exports.items()
            if "9build_hub17" in symbol_name and any("EvmHome" in symbol(s) for s in children(source))]
    arc = {}
    for root, va, owner, dbs, guards, sort, bulk, finish, cleanup in [
        (core, CORE, 0x4e521d0, 0x4e523b0, (0x51be350, 0x51bd2a0), 0x53ea0e0,
         0x4ce0120, 0x51b2290, (0x59d27d0, 0x4c2b070, 0x4c2ebd0)),
        (evm, EVM, 0x38fe5f0, 0x38ea850, (0x38f40d0, 0x38f3ad0), 0x4375ed0,
         0x3577e30, 0x38ecc10, (0x3d617d0, 0x34a4f00, 0x34a8c00)),
    ]:
        old = child(root, "hub_ownership..Owned")
        new = child(root, "ArcInner")
        dirs = child(old, "BTreeMap")
        stores = child(new, "BTreeMap")
        arc = {DIR: child(dirs, "drop_slow"), DB: child(stores, "drop_slow")}
        require(arc[DIR] != arc[DB], "same Arc drop")
        pair(va, root, "hub")
        pair(owner, old, "owned_drop")
        pair(dbs, new, "hub_drop")
        if va == CORE:
            pair(0x524daa0, dirs, "dirs_drop")
            pair(guards[0], child(dirs, "DropGuard"), "dir_guard")
            pair(0x51db260, child(dirs, "dying_next"), "dying_next")
            pair(DIR, arc[DIR], "directory_arc")
            pair(0x1697a60, child(arc[DIR], "drop_in_place"), "token_drop")
            pair(DB, arc[DB], "db_arc")
        pair(0x524ea80 if va == CORE else 0x38eee10, stores, "stores_drop")
        pair(guards[1], child(stores, "DropGuard"), "db_guard")
        collect = child(root, "BTreeMap$LT$K$C$V$GT")
        vec = child(collect, "SpecFromIter")
        fold = child(vec, "4fold")
        if va == CORE:
            pair(0x5165970, collect, "collect")
            pair(0x5b77f30, vec, "vec")
            pair(0x5b0e430, child(vec, "drop_in_place"), "vec_drop")
        pair(0x543e5b0 if va == CORE else 0x37befd0, fold, "fold")
        pair(0x57c6530 if va == CORE else 0x4524660, child(fold, "4open"), "open")
        pair(sort, child(collect, "insertion_sort"), "sort")
        pair(finish, child(collect, "drop_in_place$LT$alloc..vec..Vec"), "vec_drop")
        push = pair(bulk, child(collect, "bulk_push"), "bulk_push")
        for dst, tag, role in zip(cleanup, ("IntoIter$LT$T$C$A", "drop_in_place$LT$core..option", "Dedup"),
                                  ("into_iter", "option_drop", "dedup_drop")):
            pair(dst, child(push, tag), role)
    ensure = pair(0x15020f0, child(core, "ensure_dirs"), "ensure_dirs")
    predicate = pair(0x1500a60, child(ensure, "is_dir"), "is_dir")
    pair(0x150c590, child(predicate, "drop_in_place"), "io_drop")
    pair(0x1500b90, child(ensure, "closure"), "error")
    # Peer censuses read windows as new claims. Keep all comparisons in records.
    prior = {0x150c590, 0x38ecc10, 0x4375ed0, 0x51b2290, 0x53ea0e0, 0x5b0e430}
    windows = [dict(start=r["start"], end=r["end"]) for r in rows.values()
               if r["comparison"] and r["comparison"]["relocation_qualified"] and r["start"] not in prior]
    return dict(target_sha256=SHA256, records=list(rows.values()), windows=windows), bodies.hex()+"\n"


def controls(image):
    from copy import copy
    mutant = copy(image)
    mutant.blob = bytearray(image.blob)
    addresses = (0x25d3f95, 0x5a65194, 0x4e33fdc, 0x38b3b70, 0x4e34001, 0x38b3b9b, 0x443e3b, 0x431533,
                 0x57c6530+20, 0x4524660+20, 0x57c65df, 0x452470c, 0x1500af2,
                 0x524daa0+0x72, 0x524ea80+0x72, 0x38eee10+0x72, 0x38b3ca3)
    for va in addresses:
        offset = image.offset(va)
        # Exchange the two adjacent Arc slots at each map rather than break the address.
        if va in (0x524daa0+0x72, 0x524ea80+0x72, 0x38eee10+0x72):
            new_slot = 0x64e20f0 if va == 0x524daa0+0x72 else 0x64e2100
            mutant.blob[offset:offset+4] = (new_slot-va-4).to_bytes(4, "little", signed=True)
        else:
            mutant.blob[offset] ^= 1
        try:
            validate(mutant)
        except (ValueError, KeyError):
            pass
        else:
            raise ValueError(f"accepted changed target at {va:#x}")
        mutant.blob[offset:offset+4] = image.blob[offset:offset+4]
    print(len(addresses), "changed target operands and data rejected")


def directory_bindings(image, binary, row):
    """Check the five ThinLTO-local data references in the linked directory drop."""
    from bole_rate115 import Image
    import subprocess

    linked = Image(binary.read_bytes())
    entries = subprocess.check_output(["nm", "-S", binary], text=True).splitlines()
    symbols = {s[3]: int(s[0], 16) for s in map(str.split, entries) if len(s) == 4}
    va = symbols[row["symbol"]]
    require(linked.exact_fde(va)[1] - va == row["source_size"], "directory release extent")
    targets = {14: 0x64f01d8, 127: 0x64f01c0, 146: 0x64f01d8, 153: 0x63fe250, 160: 0x63fe278}
    for off, original in targets.items():
        edge, = [e for e in row["bindings"] if e["offset"] == off]
        dest = va + off + 4 + signed(at(linked, va + off, 4))
        require(int(edge["destination"], 16) == original and
                symbols[edge["symbol"]] + (24 if off in (14, 146) else 0) == dest, "directory binding")
        if off == 160:
            require(linked.location(dest, linked.relative()) == image.location(original, image.relative())
                    == ("library/std/src/sync/once.rs", 219, 20), "Once location")
        elif off == 153:
            require(at(linked, dest, 24) == at(image, original, 24) and
                    all(dest+k in linked.relative() and original+k in image.relative() for k in (24, 32)),
                    "Once vtable shape")
        elif off == 127:
            require(dest in linked.relative() and original in image.relative() and
                    at(linked, dest+8, 24) == at(image, original+8, 24), "lazy initializer")
        else:
            require(at(linked, dest, 4) == at(image, original, 4) == b"\x03\0\0\0", "Once state")
    print("directory drop: three build mode references, Once layout and source location verified")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    report, bodies = build(image, args.deps)
    controls(image)
    directory_bindings(image, args.deps.parent / "hub-ownership",
                       next(r for r in report["records"] if r["start"] == DIR))
    for row in report["records"]:
        result = row["comparison"]
        print(hex(row["start"]), row["role"], row["source_size"], row["end"]-row["start"],
              (result["raw_equal_bytes"], result["relocation_qualified"]) if result else "extent differs")
    for name, text in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", bodies)]:
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name)
    print(SHA256, "verified constructors and release paths")


if __name__ == "__main__":
    main()
