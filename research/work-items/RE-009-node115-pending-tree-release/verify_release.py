"""RE-009. Check all six route cleanup edges and the five #115 tree drops."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-router-construction"))
from verify_routes import (Object, ROUTERS, SHA256, STRIDES, TREES, at, compare,
                           load_image, require, sha, signed, validate)

PRIOR = 0x5246b60
FREE, PANIC = 0x64df4a0, 0x64df830


def rebuilt(directory):
    deps = directory / "release/deps"
    binary = deps.parent / "pending-tree-release"
    stem, = [p.name for p in deps.glob("pending_tree_release-*") if p.samefile(binary)]
    sizes = {n: int(size, 16) for a, size, k, n in (
        line.split() for line in subprocess.check_output(
            ["nm", "-S", "--defined-only", binary], text=True).splitlines()
        if len(line.split()) == 4) if k in ("t", "T")}
    symbols = {}
    for path in sorted(deps.glob(stem+".pending_tree_release.*.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sec, (name, body, _) in obj.functions.items():
            if name not in sizes or not ("7release17" in name or "BTreeMap" in name):
                continue
            require(len(body) == sizes[name] and name not in symbols, "linked function")
            symbols[name] = obj, sec
    found = {}
    for name, (obj, sec) in symbols.items():
        if "pending_tree_release7release17" not in name:
            continue
        (off, kind, add, (callee, _, pos)), = obj.edges(sec)
        require((off, kind, add, pos) == (33, 4, -4, 0) and
                "BTreeMap" in callee and "drop..Drop$GT$4drop" in callee, "tree edge")
        owner, key = symbols[callee]
        code = owner.functions[key][1]
        leaf = signed(code, 44)
        require(leaf not in found, "ambiguous projection")
        found[leaf] = owner, key, name
    require(set(found) == {368, 408, 544, 808}, "four entry widths")
    return found


def bindings(im, obj, sec, va, rel):
    fields = list(obj.edges(sec))
    require([(o, k, a) for o, k, a, _ in fields] ==
            [(o, 2 if o == 835 else 9, -4) for o in (51, 694, 785, 828, 835, 841)],
            "tree relocation set")
    edges = []
    for off, kind, _, (label, key, pos) in fields:
        if kind == 9:
            slot, name, dest = ((PANIC, "unwrap_failed", 0x1680c10) if off == 841 else
                                (FREE, "_rjem_sdallocx", 0x635de30))
            require(name in label and rel[slot] == dest, "allocator or panic")
            edges.append(dict(offset=off, symbol=label, address=slot, destination=dest))
        else:
            addr = 0x646ebc0 if va < 0x5000000 else 0x64a36e8
            loc = im.location(addr, rel)
            require(loc == ("library/alloc/src/collections/btree/navigate.rs", 600, 48)
                    and pos == 0 and obj.data[key][8:] == at(im, addr+8, 16), "panic location")
            (_, _, add, (_, path, start)), = obj.edges(key)
            filename = obj.data[path][add+start:]
            length = int.from_bytes(obj.data[key][8:16], "little")
            require(filename.startswith(b"/rustc/") and filename[:length].endswith(loc[0].encode()),
                    "panic source")
            edges.append(dict(offset=off, address=addr, location=loc))
    return edges


def check(directory):
    im = load_image()
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    objects = rebuilt(directory)
    rows, code = {}, bytearray()
    for i, edges in enumerate(validate(im)):
        va, stride, router = TREES[i], STRIDES[i], ROUTERS[i]
        require(edges["0x40e"] == hex(va), "cleanup target")
        if va in rows:
            require(rows[va]["stride"] == stride, "shared width")
            rows[va]["routers"].append(router)
            continue
        _, end = im.exact_fde(va)
        target = at(im, va, end-va)
        ins = list(md.disasm(target, va))
        require(sum(x.size for x in ins) == len(target) == 849, "full decode")
        leaf = (12 + 11*stride + 7) & ~7
        require(signed(target, 44) == leaf and signed(target, 92) == 10+11*stride, "leaf")
        obj, sec, parent = objects[leaf]
        label, body, relocs = obj.functions[sec]
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in relocs]
        refs = bindings(im, obj, sec, va, rel)

        def qualified(data):
            return (compare(body, data, masks)["relocation_qualified"] and
                    all(va + e["offset"] + 4 + signed(data, e["offset"]) == e["address"]
                        for e in refs))

        require(qualified(target), "tree match")
        for j in range(len(target)):
            changed = bytearray(target)
            changed[j] ^= 1
            require(not qualified(bytes(changed)), "accepted change")
        result = compare(body, target, masks)
        print(hex(va), stride, leaf, len(body), result["raw_equal_bytes"], "raw equal")
        rows[va] = dict(start=va, end=end, stride=stride, leaf=leaf, routers=[router],
                        target_hex=target.hex(), target_body_sha256=sha(target),
                        instructions=len(ins), symbol=label, caller=parent,
                        source_body_sha256=sha(body), source_offset=len(code),
                        comparison=result, relocations=masks, bindings=refs)
        code.extend(body)
    require(len(rows) == 5, "unique bodies")
    report = dict(target_sha256=SHA256, records=list(rows.values()), windows=[
        dict(start=v, end=r["end"]) for v, r in rows.items() if v != PRIOR])
    return report, code.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    report, rebuilt_hex = check(args.directory)
    for name, data in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"),
                       ("rebuilt.hex", rebuilt_hex)]:
        if args.write:
            (HERE / name).write_text(data)
        require((HERE / name).read_text() == data, name)
    print("6 routes, 5 complete tree drops, 4245 byte changes rejected, 4 new dependency bodies")
