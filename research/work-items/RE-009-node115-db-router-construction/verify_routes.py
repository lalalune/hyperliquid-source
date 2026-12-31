"""RE-009: follow the cleanup edges of all six #115 typed database constructors."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import (Object, ROUTERS, SHA256, at, compare, load_image, relative,
                    require, routes, sha, signed)

TABLES = (0x3d545e0, 0x57d79d0)
TREES = (0x3934540, 0x392e6b0, 0x392dd50, 0x524a160, 0x5246b60, 0x524a160)
STRIDES = (48, 36, 72, 48, 32, 48)
# These are signed RIP operands in the target, not a compiler comparison mask.
OPERANDS = {
    0x32: 0x64f01d8, 0x79: 0x64f01d8, 0x84: 0x64f01c0, 0xa0: 0x64f01d8,
    0xa7: 0x63fe250, 0xae: 0x63fe278, 0xbe: 0x64df9f0, 0xdc: (0x6479df0, 0x64b1038),
    0xeb: 0x64df480, 0x1b7: 0x64e0918, 0x216: (0x3d5ca00, 0x57e9350),
    0x225: 0x431b95, 0x238: 0x64df6e8, 0x255: 0x64e0f98, 0x268: 0x64e0fa0,
    0x288: 0x64df508, 0x29b: 0x64df4a0, 0x2e2: 0x64df508, 0x2fd: 0x64f01d8,
    0x32f: 0x6411220, 0x336: 0x6411248, 0x346: 0x64df9f0, 0x352: 0x64f01c0,
    0x36e: 0x64f01d8, 0x375: 0x63fe250, 0x37c: 0x63fe278, 0x38c: 0x64df9f0,
    0x398: (0x7a0590, 0x918714), 0x39f: (0x646e350, 0x649d960), 0x3aa: 0x64df770,
    0x3bc: 0x64df498, 0x3d9: 0x64df4a0, 0x3e3: TABLES, 0x3fd: 0x64df4a0,
    0x40e: TREES, 0x416: 0x63f0a50, 0x41c: 0x64df4c0,
}


def operands(index, code):
    va = ROUTERS[index]
    edges = {}
    for off, expected in OPERANDS.items():
        if isinstance(expected, tuple):
            expected = expected[index if len(expected) == 6 else index//3]
        dest = va + off + 4 + signed(code, off)
        require(dest == expected, f"router {va:#x} + {off:#x}: {dest:#x}")
        edges[hex(off)] = hex(dest)
    require(code[0x3e2] == code[0x40d] == 0xe8, "landing pad call")
    return edges


def validate(image):
    rel = image.relative()
    routes(image)
    for slot, body in [(0x64df830, 0x1680c10), (0x64df4a0, 0x635de30),
                       (0x64e20f0, 0x1697b60), (0x64df770, 0x1680bd0),
                       (0x64e0fb0, 0x1560ab0), (0x64e0020, 0x14c3b30),
                       (0x64e0b68, 0x150ce90), (0x64e0b70, 0x150cf50)]:
        require(rel[slot] == body, "callee")
    for field in OPERANDS[0x39f]:
        require(image.location(field, rel) == ("db/src/db_hub.rs", 51, 18), "indexing location")
    for addr in OPERANDS[0x398]:
        require(at(image, addr, 22) == b"no entry found for key", "index panic")
    for addr, op, dest in [(0x1546799, "488d35", 0x448b77), (0x15467ba, "488d35", 0x466d9c),
                           (0x15467d1, "ff15", 0x64e0fb0), (0x1546838, "488d35", 0x43aa84),
                           (0x1546859, "ff15", 0x64e0020), (0x1546110, "488d35", 0x43ab07),
                           (0x154613c, "ff15", 0x64e0020), (0x150ceb2, "488d05", 0x465bc9)]:
        require(relative(image, addr, bytes.fromhex(op)) == dest, "writer operand")
    for addr, raw in [(0x448b77, b"\xc0\x06/data/\xc0\0"), (0x466d9c, b"daily_liner"),
                      (0x43aa84, b"\xc0\x01/\xc0\0"), (0x43ab07, b"\xc0\x08/hourly/\xc0\x01/\xc0\0"),
                      (0x465bc9, b"%Y%m%d"), (0x1546046, bytes.fromhex("c683a8000000018883a9000000")),
                      (0x1546969, bytes.fromhex("c683a800000000c683aa00000000"))]:
        require(at(image, addr, len(raw)) == raw, "writer data")
    template = bytearray(at(image, ROUTERS[0], 1056))
    for i, va in enumerate(ROUTERS):
        code = at(image, va, 1056)
        edges = operands(i, code)
        for off in OPERANDS:
            template[off:off+4] = code[off:off+4]
        require(template == code, "unexpected non-operand router difference")
        for off in list(OPERANDS) + [0x3e2, 0x40d]:
            mutation = bytearray(code)
            mutation[off] ^= 1
            try:
                operands(i, mutation)
            except ValueError:
                continue
            raise ValueError(f"accepted router mutation {va+off:#x}")
        yield edges


def build(image, deps):
    objects = {}
    for file in sorted(deps.glob("db_router-*.db_router*.o")):
        data = file.read_bytes()
        if data.startswith(b"\x7fELF"):
            owner = Object(data)
            for key, (symbol, _, _) in owner.functions.items():
                objects[symbol] = owner, key

    def reference(obj, sec, symbol):
        (ref,) = [ref for _, _, _, ref in obj.edges(sec) if symbol in ref[0]]
        name, key, value = ref
        require(not value, "interior reference")
        return (obj, key) if key else objects[name]

    pairs = {}
    for name, (obj, sec) in objects.items():
        if "5route17h" not in name:
            continue
        tree, key = reference(obj, sec, "BTreeMap")
        leaf = signed(tree.functions[key][1], 0x2c)
        require(leaf not in pairs, "duplicate leaf")
        pairs[leaf] = ((obj, sec), reference(obj, sec, "drop_in_place$LT$db_router..Table"), (tree, key))
    require(set(pairs) == {0x170, 0x198, 0x220, 0x328}, "tree projections")
    rows, bodies = {}, bytearray()

    def pair(va, source, role):
        obj, sec = source
        name, code, rels = obj.functions[sec]
        if va in rows:
            require(rows[va]["source_body_sha256"] == sha(code), "inconsistent duplicate")
            return
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        edges = []
        for off, kind, add, (label, key, pos) in obj.edges(sec):
            edge = dict(offset=off, symbol=label)
            edges.append(edge)
            if role not in ("tree", "table"):
                continue
            require(kind in (2, 9) and add == -4, "cleanup relocation")
            dest = va + off + 4 + signed(target, off)
            edge["destination"] = hex(dest)
            if kind == 9:
                require({0x64df4a0: "_rjem_sdallocx", 0x64e20f0: "drop_slow",
                         0x64df830: "unwrap_failed"}[dest] in label, "cleanup symbol")
                edge["resolved"] = hex(image.relative()[dest])
            else:
                require(not pos and obj.data[key][8:] == at(image, dest+8, 16), "source location fields")
                location = image.location(dest, image.relative())
                require(location == ("library/alloc/src/collections/btree/navigate.rs", 600, 48), "location")
                (pointer,) = list(obj.edges(key))
                _, path, start = pointer[3]
                require(obj.data[path][start+pointer[2]:].startswith(b"/rustc/") and
                        location[0].encode() in obj.data[path][start+pointer[2]:][:95], "source file")
                edge["location"] = location
        if role in ("tree", "table"):
            # Two independent rebuilds disagree with the initial tree captures.
            # Keep them as negative results. No instruction-order masking.
            expected = [] if role == "table" else [
                67, 68, 69, 70, 72, 73, 74, 500, 501, 502, 503, 505, 506, 507
            ]
            require(result and result["relocation_qualified"] == (role == "table")
                    and result["non_relocation_difference_offsets"] == expected, f"cleanup {va:#x}")
            changed = bytearray(code)
            changed[0] ^= 1
            require(compare(changed, target, masks)["non_relocation_difference_offsets"]
                    == [0] + expected, "modified entry")
        rows[va] = dict(start=va, end=end, role=role, symbol=name, target_hex=target.hex(),
                        source_size=len(code), source_offset=len(bodies), target_body_sha256=sha(target),
                        source_body_sha256=sha(code), relocations=masks, bindings=edges, comparison=result)
        bodies.extend(code)

    for i, operands_by_offset in enumerate(validate(image)):
        va = ROUTERS[i]
        tree = TREES[i]
        leaf = signed(at(image, tree+0x2c, 4))
        stride = STRIDES[i]
        require(leaf == (12+11*stride+7) & ~7 and
                signed(at(image, tree+0x5c, 4)) == 10+11*stride, "B-tree metadata")
        root, table_drop, tree_drop = pairs[leaf]
        pair(va, root, "router")
        rows[va].update(target_operands=operands_by_offset, leaf_size=leaf, entry_stride=stride)
        pair(TABLES[i//3], table_drop, "table")
        pair(tree, tree_drop, "tree")
    for va, name in [(0x1546700, "Writer5daily"), (0x1546000, "Writer6hourly")]:
        (source,) = [obj for sym, obj in objects.items() if name in sym]
        pair(va, source, "writer")
    # Peer censuses read windows as new claims. Keep all comparisons in records.
    windows = [dict(start=r["start"], end=r["end"]) for r in rows.values()
               if r["comparison"] and r["comparison"]["relocation_qualified"]]
    return dict(target_sha256=SHA256, records=list(rows.values()), windows=windows), bodies.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = build(load_image(), args.deps)
    for row in report["records"]:
        result = row["comparison"]
        print(hex(row["start"]), row["role"], row["source_size"], row["end"]-row["start"],
              (result["raw_equal_bytes"], result["relocation_qualified"]) if result else "extent differs")
    for name, text in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", bodies)]:
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name)
    print(SHA256, "six routers, 234 mutated operands and opcodes rejected, all matched entries checked")


if __name__ == "__main__":
    main()
