"""Follow three #115 maintenance tree types into their linked split routines."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-001-agent-maintenance-3be7fc0"
spec = importlib.util.spec_from_file_location("maintenance", BASE / "verify.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
from byte_progress import compare, digest, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
filt = m.family.parent
# Size, LSDA call-site table length (zero for no LSDA), Rust symbol fragment.
BODIES = {
    0x4716520: (421, 0, "12get_index_of17"),
    0x3ed2380: (290, 0, "12get_index_of17"),
    0x3d83c80: (120, 0, "Bucket"),
    0x3da7d60: (984, 23, "retain_in_order28_"),
    0x3d3a760: (459, 11, "4fold17"),
    0x3900b00: (335, 0, "6insert17"),
    0x3900d60: (389, 0, "6insert17"),
    0x370e9c0: (277, 0, "12insert_entry17"),
    0x370cdc0: (285, 0, "12insert_entry17"),
    0x3710f00: (299, 0, "12insert_entry17"),
    0x34bd400: (2458, 56, "16insert_recursing17"),
    0x34bdda0: (2499, 56, "16insert_recursing17"),
    0x34d4d40: (2654, 56, "16insert_recursing17"),
}
# (source function VA in node, displacement offset, expected destination)
EDGES = [
    (0x3d97a90, 0x9c, 0x4716520), (0x3d97a90, 0x2fb, 0x4716520),
    (0x3d973d0, 0x74, 0x4716520),
    (0x4716520, 0xa1, 0x45927a0), (0x4716520, 0x199, 0x3ed2380),
    (0x3d97260, 0x5e, 0x3d83c80),
    (0x3d97260, 0x37, 0x3da7d60), (0x3d97260, 0xcc, 0x3da7d60),
    (0x3d97a90, 0x214, 0x370e9c0), (0x3d97a90, 0x2ab, 0x370e9c0),
    (0x3d973d0, 0x24e, 0x3900b00),
    (0x3da7d60, 0x24, 0x4716520),
    (0x3da7d60, 0x358, 0x3d3a760), (0x3d3a760, 0x85, 0x370e9c0),
    (0x3900b00, 0x130, 0x3710f00), (0x3900d60, 0x166, 0x370cdc0),
    (0x370e9c0, 0x54, 0x34bd400), (0x370cdc0, 0x56, 0x34bdda0),
    (0x3710f00, 0x5f, 0x34d4d40),
]
ALLOCATIONS = {0x34bd400: (232, 328), 0x34bdda0: (368, 464), 0x34d4d40: (456, 552)}
IMPORTS = {**filt.IMPORTS, 0x64df508: "memcpy"}
GOT = {**filt.SLOTS, 0x64df570: 0x16817e0, 0x64df830: 0x1680c10}
TAGS = {**filt.NAMES, 0x64df570: "16slice_index_fail", 0x64df830: "13unwrap_failed"}
MESSAGES = {
    0x4585c0: b"assertion failed: idx < CAPACITY",
    0x797df5: b"assertion failed: src.len() == dst.len()",
    0x797e1d: b"assertion failed: edge.height == self.node.height - 1",
    0x797d67: b"assertion failed: edge.height == self.height - 1",
}
LOCATIONS = {
    0x6465068: (416, 46), 0x6465080: (670, 9), 0x6465098: (694, 9),
    0x64650b0: (698, 9), 0x64650c8: (240, 77), 0x6465110: (1876, 5),
    0x6465128: (1232, 35), 0x6465140: (1299, 36), 0x6465158: (1027, 9),
}


def constant(img, va, key):
    if key in MESSAGES:
        msg = MESSAGES[key]
        require(img.read(va, len(msg)) == msg, "assertion text")
        return msg.decode()
    name = "map/entry.rs" if key == 0x6465068 else "node.rs"
    path = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/" + name
    meta = struct.unpack("<QII", img.read(va + 8, 16))
    require(meta == (len(path), *LOCATIONS[key]), "location coordinates")
    require(img.read(img.relative[va], len(path)) == path.encode(), "source path")
    return [path, *meta[1:]]


def unwind(img, va, size, length, personality):
    f = img.extent(va, size) if length else filt.plain_frame(img, va, size)
    cie, fde = (bytes.fromhex(f[k + "_hex"]) for k in ("cie", "fde"))
    if not length:
        return f, (cie, fde[12:])
    slot = m.dest(cie, f["cie"], 19) - 4
    require(img.relative[slot] == personality, "personality")
    table = img.read(f["lsda"], length + 4)
    require(table[:4] == bytes([255, 255, 1, length]), "LSDA header")
    f.update(slot=slot, personality=personality, lsda_hex=table.hex())
    return f, (cie[:19] + cie[23:], fde[12:17] + fde[21:], table)


def controls(a, b, x, y, rows):
    def valid(t, s):
        return (len(t) == len(s) == len(a) and
                all(m.dest(t, x, r["offset"]) == r["target"] and
                    m.dest(s, y, r["offset"]) == r["linked"] for r in rows) and
                compare(s, t, rows)["relocation_qualified"])

    require(valid(a, b), "positive comparison")
    for i in range(len(b)):
        changed = bytearray(b)
        changed[i] ^= 1
        require(not valid(a, changed), "undetected source change")
    for row in rows:
        changed = bytearray(a)
        changed[row["offset"]] ^= 1
        require(not valid(changed, b), "undetected redirected target")
    for t, s in ((a[:-1], b), (a + b"\0", b), (a, b[:-1]), (a, b + b"\0")):
        require(not valid(t, s), "undetected boundary change")
    return len(b) + len(rows) + 4


def analyse(node, path):
    parent, _ = m.analyse(node, path)
    require(parent["text_sha256"] == json.loads((BASE / "records.json").read_text())["text_sha256"],
            "maintenance build drift")
    img = m.Image(path)
    symbols = img.elf.get_section_by_name(".symtab")
    personality, = [s["st_value"] for s in symbols.iter_symbols() if s.name == "rust_eh_personality"]
    rels = {r["r_offset"]: r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()}
    linked = {r["start"]: r["linked"] for r in parent["retains"] + parent["helpers"]}
    for wrapper, (_, loop, _, _) in m.family.PATHS.items():
        if wrapper in linked:
            off = min(m.family.layout(wrapper)[2])
            linked[loop] = m.dest(img.read(linked[wrapper], off + 4), linked[wrapper], off)
    trace = []
    for x, off, child in EDGES:
        y = linked[x]
        t, s = node.read(x, off + 4), img.read(y, off + 4)
        z = m.dest(s, y, off)
        require(t[off-1] == s[off-1] == 0xe8 and m.dest(t, x, off) == child, "tree edge")
        require(linked.setdefault(child, z) == z, "shared insertion diverged")
        trace.append([x, off, child, y, z])
    records, bodies = [], bytearray()
    targets = dict(linked)
    for x, (n, length, tag) in BODIES.items():
        y = linked[x]
        fn, = [s for s in symbols.iter_symbols() if s["st_value"] == y and tag in s.name]
        require(fn["st_info"]["type"] == "STT_FUNC" and fn["st_size"] == n, "symbol extent")
        t, left = unwind(node, x, n, length, 0x5cad7b0)
        p, right = unwind(img, y, n, length, personality)
        if x in (filt.FILTER, filt.FOLD):
            # Only these two source FDEs have four extra DW_CFA_nop bytes.
            left = (left[0], left[1] + bytes(4), left[2])
        require(left == right, f"unwind {x:x}")
        a, b = node.read(x, n), img.read(y, n)
        fields = []
        for (i, u, op), (j, w, verb) in zip(m.references(a, x), m.references(b, y), strict=True):
            require(i == j and op == verb and targets.setdefault(u, w) == w, "reference")
            r = rels[y + i]
            sym = symbols.get_symbol(r["r_info_sym"])
            kind, add = r["r_info_type"], r["r_addend"]
            row = dict(offset=i, width=4, type=kind, addend=add, symbol=sym.name,
                       symbol_va=sym["st_value"], target=u, linked=w)
            if u in filt.CONSTANTS or u in filt.LOCATIONS:
                require(kind == 2 and add == -4 and sym["st_value"] == w, "lookup PC32")
                if u in filt.CONSTANTS:
                    row["constant_hex"] = filt.CONSTANTS[u]
                    require(node.read(u, 16) == img.read(w, 16) == bytes.fromhex(filt.CONSTANTS[u]),
                            "hash constant")
                else:
                    row.update(target_location=filt.location(node, u, u, True),
                               linked_location=filt.location(img, w, u, False))
            elif u in MESSAGES or u in LOCATIONS:
                require(kind == 2 and sym["st_value"] + add + 4 == w, "PC32")
                row["data"] = constant(node, u, u)
                require(row["data"] == constant(img, w, u), "constant mismatch")
            elif u in IMPORTS or u in GOT:
                require(kind == 9 and add == -4, "GOTPCREL")
                if u in IMPORTS:
                    require(sym.name == IMPORTS[u], "import symbol")
                    filt.imported(node, u, sym.name)
                    filt.imported(img, w, sym.name)
                else:
                    require(node.relative[u] == GOT[u] and img.relative[w] == sym["st_value"]
                            and TAGS[u] in sym.name, "GOT helper")
                    row.update(node_helper=GOT[u], probe_helper=img.relative[w])
            else:
                require(kind == 4 and add == -4 and op == "call", "PLT32")
                if u == m.PLT:
                    require(sym.name == "_Unwind_Resume", "resume")
                    row.update(node_slot=m.primary.resume(node, u), probe_slot=m.primary.resume(img, w))
                else:
                    require(sym["st_value"] == w, "direct call")
                    expected = TAGS[u] if u == filt.WRITE else BODIES[u][2]
                    require((x, i, u) in EDGES and expected in sym.name, "direct edge")
            fields.append(row)
        require(sorted(k-y for k in rels if y <= k < y+n) == [r["offset"] for r in fields],
                "relocation coverage")
        if x in ALLOCATIONS:
            leaf, inner = ALLOCATIONS[x]
            sizes = [ins.operands[1].imm for ins in m.MD.disasm(a, x)
                     if ins.mnemonic == "mov" and ins.op_str.startswith("edi, 0x")]
            require(sizes == [leaf, inner, inner], "allocation sizes")
        rejected = controls(a, b, x, y, fields)
        records.append(dict(start=x, linked=y, name=fn.name, target_frame=t, source_frame=p,
                            source_offset=len(bodies), target_sha256=digest(a), source_sha256=digest(b),
                            fields=fields, comparison=compare(b, a, fields), rejected=rejected))
        bodies.extend(b)
    require(len(set(targets.values())) == len(targets), "alias")
    return dict(target_sha256=SHA, text_sha256=parent["text_sha256"], edges=trace,
                functions=records), bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = m.Image(m.ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == SHA, "target")
    first, second = [analyse(node, args.directory / name / "release/pending_prune")
                     for name in ("first", "second")]
    require(first == second, "build drift")
    doc, bodies = first
    print("node #115", SHA)
    print("two maintenance builds, .text", doc["text_sha256"])
    print("target VA / linked VA / bytes / raw equal / equal outside fields / fields / rejected")
    totals = [0] * 5
    for r in doc["functions"]:
        metrics = r["comparison"]
        stats = [metrics["bytes"], metrics["raw_equal_bytes"], metrics["equal_non_relocation_bytes"],
                 len(r["fields"]), r["rejected"]]
        print(hex(r["start"]), hex(r["linked"]), *stats)
        totals = [v + w for v, w in zip(totals, stats)]
    print("total", *totals)
    print("recursive insertion VA / leaf allocation / internal allocation")
    for va, sizes in ALLOCATIONS.items():
        print(hex(va), *sizes)
    for name, data in (("bodies.bin", bodies), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name + " drift")


if __name__ == "__main__":
    main()
