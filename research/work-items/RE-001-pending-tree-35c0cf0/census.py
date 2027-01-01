"""Follow pending expiration through B-tree lookup, extraction, removal and balancing."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.parent / "RE-001-agent-tree-inserts"
sys.path.insert(0, str(PROBE))
import rehash
from byte_progress import compare, digest, require

trees, m = rehash.trees, rehash.m
WINDOW_PREFIX = "node115-i3914-pending-tree-"
LOWER, EXTRACT, REMOVE, LEAF = 0x35c0cf0, 0x39139b0, 0x35bcbf0, 0x35aad30
MERGE, LEFT, RIGHT = 0x3534340, 0x3526e50, 0x352a690
TABLE = 0x797c7c
FUNCTIONS = {
    LOWER: (548, "11lower_bound17"), EXTRACT: (592, "ExtractIfInner"),
    REMOVE: (669, "remove_kv_tracking"), LEAF: (1962, "14remove_leaf_kv17"),
    MERGE: (949, "25merge_tracking_child_edge17"),
    LEFT: (648, "15bulk_steal_left17"), RIGHT: (751, "16bulk_steal_right17"),
}
EDGES = {EXTRACT: [(529, REMOVE)], REMOVE: [(292, LEAF), (526, LEAF)],
         LEAF: [(401, MERGE), (424, LEFT), (466, RIGHT), (1839, LEFT), (1865, RIGHT)]}
# Byte lengths include the entire literal, with no C terminator.
TEXT = {0x797d97: 61, 0x797dd4: 33, 0x797df5: 40, 0x797e52: 40,
        0x797ea1: 51, 0x797ed4: 39, 0x797efb: 50, 0x797f2d: 40,
        0x797f55: 142, 0x797fe3: 42}


def location(img, addr):
    length, line, col = struct.unpack("<QII", img.read(addr + 8, 16))
    require(0 < length < 160, "path length")
    path = img.read(img.relative[addr], length).decode()
    require(path.startswith("/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/")
            and path.split("/")[-1] in ("map.rs", "node.rs"), "alloc location")
    return [path, line, col]


def dispatch(node, img, syms, y, address):
    rels = {r["r_offset"]: r for r in img.elf.get_section_by_name(".rela.rodata").iter_relocations()
            if address <= r["r_offset"] < address + 16}
    require(sorted(rels) == list(range(address, address+16, 4)), "table extent")
    rows = []
    for off, delta in enumerate((0x31, 0xfc, 0x1d7, 0x1f1)):
        pos = off * 4
        r = rels[address+pos]
        sym = syms.get_symbol(r["r_info_sym"])
        require(r["r_info_type"] == 2 and sym["st_value"] + r["r_addend"] - pos == y + delta,
                "table PC32")
        row = dict(offset=pos, type=2, symbol_va=sym["st_value"], addend=r["r_addend"], arm=delta)
        for elf, base, table, side in [(node, LOWER, TABLE, "target"), (img, y, address, "source")]:
            raw = elf.read(table+pos, 4)
            starts = {i.address for i in m.MD.disasm(elf.read(base, 548), base)}

            def valid(data):
                dest = table + int.from_bytes(data, "little", signed=True)
                return dest == base + delta and dest in starts

            require(valid(raw), "dispatch arm")
            for j in range(4):
                bad = bytearray(raw)
                bad[j] ^= 1
                require(not valid(bad), "undetected table change")
            row[side] = raw.hex()
        rows.append(row)
    return rows


def analyse(node, path):
    prior, raw = rehash.analyse(node, path, allocator=True)
    require(json.loads(json.dumps(prior)) == json.loads((PROBE/"allocator.json").read_text())
            and raw == (PROBE/"allocator.bin").read_bytes(), "prior replay")
    img = m.Image(path)
    syms = img.elf.get_section_by_name(".symtab")
    funcs = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    rels = {r["r_offset"]: r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()}
    caller, = [s["st_value"] for s in funcs if "10retain_mut17" in s.name and s["st_size"] == 1040]
    linked = {x: y for x, y, _ in prior["previous"]}
    roots = []
    for off, x in [(227, LOWER), (303, EXTRACT), (684, LOWER), (751, EXTRACT)]:
        y = m.dest(img.read(caller, 1040), caller, off)
        require(m.dest(node.read(0x3d96e50, 1040), 0x3d96e50, off) == x and
                linked.setdefault(x, y) == y, "pending loop edge")
        roots.append([off, x, y])
    records, bodies = [], bytearray()
    for x, (size, tag) in FUNCTIONS.items():
        y = linked[x]
        fn, = [s for s in funcs if s["st_value"] == y and tag in s.name]
        require(fn["st_size"] == size, "symbol extent")
        t, left = trees.unwind(node, x, size, 0, None)
        p, right = trees.unwind(img, y, size, 0, None)
        require(left == right, "CIE or CFI")
        a, b = node.read(x, size), img.read(y, size)
        fields = []
        for (i, u, op), (j, w, verb) in zip(m.references(a, x), m.references(b, y), strict=True):
            require(i == j and op == verb and linked.setdefault(u, w) == w, "operand binding")
            rel = rels[y+i]
            sym = syms.get_symbol(rel["r_info_sym"])
            kind, add = rel["r_info_type"], rel["r_addend"]
            row = dict(offset=i, width=4, type=kind, addend=add, target=u, linked=w,
                       symbol=sym.name, symbol_va=sym["st_value"])
            if u in FUNCTIONS:
                require(kind == 4 and op == "call" and sym["st_value"]+add+4 == w, "PLT32")
            elif u in trees.IMPORTS or u in rehash.SLOTS:
                require(kind == 9 and add == -4, "GOTPCREL")
                if u in trees.IMPORTS:
                    require(sym.name == trees.IMPORTS[u], "import")
                    trees.filt.imported(node, u, sym.name)
                    trees.filt.imported(img, w, sym.name)
                else:
                    dest = rehash.SLOTS[u]
                    require(node.relative[u] == dest and img.relative[w] == sym["st_value"]
                            and rehash.TAGS[u] in sym.name and
                            linked.setdefault(dest, img.relative[w]) == img.relative[w], "GOT binding")
                    row.update(node_helper=dest, source_helper=img.relative[w])
            else:
                require(kind == 2 and op == "lea" and sym["st_value"]+add+4 == w, "PC32")
                if u in TEXT:
                    literal = node.read(u, TEXT[u])
                    require(literal == img.read(w, len(literal)), "literal")
                    row["literal"] = literal.decode()
                elif u != TABLE:
                    row["location"] = location(node, u)
                    require(row["location"] == location(img, w), "Location")
            fields.append(row)
        require(sorted(k-y for k in rels if y <= k < y+size) == [r["offset"] for r in fields], "coverage")
        require([(r["offset"], r["target"]) for r in fields if r["type"] == 4] == EDGES.get(x, []),
                "removal route")
        records.append(dict(start=x, end=x+size, linked=y, symbol=fn.name, target_frame=t, source_frame=p,
                            target_body_sha256=digest(a), source_body_sha256=digest(b), source_offset=len(bodies),
                            fields=fields, rejected=trees.controls(a, b, x, y, fields), comparison=compare(b, a, fields)))
        bodies.extend(b)
    require(len(linked) == len(set(linked.values())), "unexpected alias")
    require([(r["offset"], r["target"]) for r in records[0]["fields"]] ==
            [(36, TABLE), (153, 0x64dfb50), (310, 0x64dfb50), (467, TABLE)], "lower bound")
    return dict(target_sha256=trees.SHA, text_sha256=prior["text_sha256"], caller=caller, roots=roots,
                table=dispatch(node, img, syms, linked[LOWER], linked[TABLE]), records=records), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    require(r["start"] == LOWER and r["comparison"]["relocation_qualified"], "lower bound")
    if r["source_offset"] < 0:
        raise ValueError('pending-tree source_offset is negative: ' + str(r["source_offset"]))
    path = HERE.relative_to(ROOT).as_posix()
    binary, evidence = path + "/bodies.bin", path + "/census.json"
    window = dict(
        id=WINDOW_PREFIX + "35c0cf0", component="l1-shared", dependency="rust-alloc", target="node115",
        label="alloc B-tree lower_bound for pending address/deadline traversal (0x35c0cf0)",
        start=LOWER, end=r["end"], target_body_sha256=r["target_body_sha256"],
        source=dict(path=binary, encoding="binary", offset=r["source_offset"], length=548,
                    body_sha256=r["source_body_sha256"]),
        source_kind="Rust 1.95.0 alloc BTreeSet over address and chrono deadline",
        boundary_basis="Complete node115 and probe FDEs and linked Rust function symbol, four .rela.text fields",
        evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "fields"]))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, evidence: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = m.Image(ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "node")
    a, b = [analyse(node, args.directory / k / "release/pending_prune") for k in ("first", "second")]
    require(a == b, "drift")
    doc, bodies = a
    print("node #115", trees.SHA, "two builds", doc["text_sha256"])
    print("dispatch", [hex(r["arm"]) for r in doc["table"]], "32 mutations rejected")
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), hex(r["linked"]), c["bytes"], "bytes", c["raw_equal_bytes"], "raw",
              c["equal_non_relocation_bytes"], "outside", len(r["fields"]), "fields", r["rejected"], "rejected")
    for name, data in (("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "drift " + name)


if __name__ == "__main__":
    main()
