"""MIT. Extract ThinLTO compiler inputs without opening the target or prior results."""
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u

check = u.require


def probe(root, crate):
    release = root / "release"
    elf = u.Image((release / crate).read_bytes())
    # Use only objects produced for this executable, even in a shared Cargo cache.
    binary, = [p for p in sorted((release / "deps").glob(crate + "-*")) if p.samefile(release / crate)]
    prefixes = [crate + "."] + (["const_oid-"] if crate == "libs34" else [])
    objects = [u.Object(p.read_bytes()) for prefix in prefixes
               for p in sorted(binary.parent.glob(binary.name + "." + prefix + "*rcgu.o"))]
    units = {name: (obj, sec) for obj in objects for names, sec, x, n in obj.functions()
             if x == 0 and n == len(obj.section(sec)) for name in names}
    check(len(units) > 0, "no post-LTO functions")
    return elf, objects, units


def unique(units, size, *terms):
    name, = [name for name, (obj, sec) in units.items()
             if len(obj.section(sec)) == size and all(t in name for t in terms)]
    return name


def capture(env, name):
    image, _, units = env
    obj, sec = units[name]
    raw, mask = obj.body(sec, 0, len(obj.section(sec)))
    frame = obj.frame(sec, 0)
    rels = []
    for at, (ty, idx, add) in sorted(obj.relocations(sec).items()):
        check(add == -4 and ty in (2, 4, 9) and raw[at:at+4] == bytes(4), "rel32")
        rels.append(dict(offset=at, kind=ty, addend=add, width=4, symbol=obj.symbol(idx)))
    check(mask == tuple((r["offset"], 4) for r in rels), "object mask")
    check(frame["range"] == len(raw), "object FDE")
    result = dict(symbol=name, code=raw.hex(), fields=rels, cfi=u.trimmed(frame["cfa"]).hex(),
                  cie=frame["cie"].hex(), personality=frame["personality"])
    if frame["lsda"] is not None:
        i, pos, _, _, _ = obj._sites[sec, 0]
        table, offset = obj.place(obj.relocations(i)[pos+17])
        table = obj.section(table)[offset:]
        check(table.rstrip(b"\0") == frame["lsda"].rstrip(b"\0") and
              len(table) == (len(frame["lsda"]) + 3) & ~3, "padded LSDA")
        result.update(lsda=table.hex(), sites=len(frame["sites"]), parsed=len(frame["lsda"]))
    if name in image.symbols:
        va = image.symbols[name]
        linked = image.body(va, len(raw))
        linked_frame = image.frame(va)
        linked_frame["cfa"] = u.trimmed(linked_frame["cfa"])
        check(u.same_code(raw, mask, linked), "local link changed nonrelocation bytes")
        check(not u.differences({**frame, "cfa": u.trimmed(frame["cfa"])}, linked_frame),
              "local link changed CFI/LSDA")
        result["local_link"] = {}
        for f in rels:
            pos = f["offset"]
            addr = va + pos + 4 + struct.unpack_from("<i", linked, pos)[0]
            endpoint = int(image.slots[addr], 16) if f["kind"] == 9 and image.slots.get(addr, "").startswith("0x") else addr
            if f["kind"] == 9 and image.slots.get(addr) == f["symbol"]:
                endpoint = image.symbols[f["symbol"]]
            if f["symbol"] in image.symbols:
                check(endpoint == image.symbols[f["symbol"]], "link endpoint " + f["symbol"])
            result["local_link"][str(pos)] = hex(addr)
    return result


def literal(env, name):
    image, objects, _ = env
    raw, = [obj.section(sec)[pos:pos+size] for obj in objects
            for n, _, sec, pos, size in obj.syms if sec and size and obj.text(n) == name]
    off = image._offset(".rodata", image.symbols[name])
    check(image.data[off:off+len(raw)] == raw, "local literal")
    return raw.hex()


def libraries(env):
    image, _, units = env
    tx = capture(env, unique(units, 254, "EthereumTxEnvelope", "11encode_2718"))
    err = capture(env, unique(units, 104, "7missing17h"))
    oid = capture(env, unique(units, 61, "Debug$GT$3fmt"))
    obj, sec = units[tx["symbol"]]
    _, index, delta = obj.relocations(sec)[27]
    switch = obj.syms[index][2]
    check(delta == -4 and obj.section(switch) == bytes(20), "switch storage")
    tx["switch"] = []
    base = int(tx["local_link"]["27"], 16)
    for i, (kind, sym, add) in sorted(obj.relocations(switch).items()):
        check(i == 4*len(tx["switch"]) and kind == 2 and obj.syms[sym][2:4] == (sec, 0), "case")
        tx["switch"].append(add)
        encoded, = struct.unpack_from("<i", image.data, image._offset(".rodata", base+i))
        check(encoded + base == image.symbols[tx["symbol"]] + add - i, "local case")
    for r in tx["fields"][2:]:
        obj, sec = units[r["symbol"]]
        typed = [obj.symbol(idx) for _, idx, _ in obj.relocations(sec).values()
                 if re.search("rlp_encoded_fields_length|rlp_encode_fields", obj.symbol(idx))]
        check(len(typed) == 2, "route")
        r["typed"] = typed
        r["probe_callee_size"] = len(obj.section(sec))
    out = {"envelope": tx, "evm_db": err, "oid": oid}
    for row, role in [(err, "str_fmt"), (oid, "oid_fmt")]:
        row["literal"] = literal(env, row["fields"][1]["symbol"])
        out[role] = capture(env, row["fields"][0]["symbol"])
    out["custom"] = capture(env, err["fields"][2]["symbol"])
    check(all("local_link" in r for r in out.values()), "retain all library witnesses")
    return out


def rows(env):
    _, _, units = env
    row = capture(env, unique(units, 555, "drop_in_place", "rows..BlockAndReceipts"))
    poll = capture(env, unique(units, 323, "drop_in_place", "Poll", "BlockAndReceipts"))
    check(sum(r["symbol"] == row["symbol"] for r in poll["fields"]) == 2, "Poll edges")
    result = {"row": row, "poll": poll}
    check(all("local_link" in r for r in result.values()), "row and poll links")
    by_offset = {r["offset"]: r["symbol"] for r in row["fields"]}
    for pos, role in [(267, "iter"), (298, "slice"), (516, "entries"), (531, "map")]:
        result[role] = capture(env, by_offset[pos])
    for r in row["fields"]:
        if r["symbol"] in units:
            obj, sec = units[r["symbol"]]
            r["probe_callee_size"] = len(obj.section(sec))
    return result


if __name__ == "__main__":
    scratch = Path(sys.argv[1])
    output = libraries(probe(scratch / "lib", "libs34"))
    output.update(rows(probe(scratch / "rows", "evm_block_node_176cc20")))
    print(json.dumps(output, indent=2, sort_keys=True))
