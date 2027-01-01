"""Compare the maintenance caller and both iterator cleanup paths in one ELF."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-agent-cleanup-39052e0"))
import cleanup as c
import vacant
from cleanup import compare, digest, m, require, trees

PENDING = 0x392ffe0
SIZES = {m.START: m.SIZE, **c.BODIES, vacant.ENTRY: 1030, PENDING: 849,
         0x4717440: 363, 0x45927a0: 471, 0x3ee64f0: 300}
NAMES = {**m.NAMES, PENDING: "4drop17", vacant.FINISH: "11finish_grow17"}
SLOTS = {**c.GOT, **{u: (x, vacant.TAGS[u]) for u, x in vacant.SLOTS.items()},
         **{u: (x, m.ROLES[u]) for u, x in m.GOT.items()}}


def unwind(image, va, target, personality):
    if target in (m.START, vacant.ENTRY):
        f = (m.frame if target == m.START else vacant.frame)(image, va)
        require(f["personality"] == personality, "personality")
        cie, fde = (bytes.fromhex(f[k + "_hex"]) for k in ("cie", "fde"))
        return f, (cie[:19]+cie[23:], fde[12:17]+fde[21:], bytes.fromhex(f["lsda_hex"]))
    require(target in SIZES, "unwind target")
    size = {c.PAIR: 16, c.SINGLE: 16, PENDING: 11}.get(target, 0)
    return trees.unwind(image, va, SIZES[target], size, personality)


def reference(node, img, symbols, rel, u, w):
    sym = symbols.get_symbol(rel["r_info_sym"])
    kind, add = rel["r_info_type"], rel["r_addend"]
    base = sym["st_value"]
    data = dict(type=kind, addend=add, symbol=sym.name, symbol_va=base)
    if u in SLOTS:
        fn, name = SLOTS[u]
        require(kind == 9 and add == -4 and name in sym.name and node.relative[u] == fn
                and img.relative[w] == base, "GOTPCREL")
        data.update(target_fn=fn, linked_fn=base)
    elif u == m.PLT:
        require(kind == 4 and add == -4 and sym.name == "_Unwind_Resume", "resume")
        m.primary.resume(node, u)
        m.primary.resume(img, w)
    elif u == 0x45927a0:
        data["local"] = m.local_writer(img, symbols, sym, kind, add, w).name
    elif u in NAMES:
        require(kind == 4 and add == -4 and base == w and NAMES[u] in sym.name
                and sym["st_info"]["type"] == "STT_FUNC", "PLT32")
    else:
        require(kind == 2 and base + add + 4 == w, "PC32")
        if u in c.LOC:
            for elf, va in ((node, u), (img, w)):
                require(elf.read(va+8, 16) == struct.pack("<QII", len(c.NAV), *c.LOC[u])
                        and elf.read(elf.relative[va], len(c.NAV)) == c.NAV, "navigate location")
            data["location"] = [c.NAV.decode(), *c.LOC[u]]
        elif u in m.primary.LITERALS:
            value = m.primary.LITERALS[u]
            require(node.read(u, len(value)) == img.read(w, len(value)) == value, "literal")
            data["literal"] = value.hex()
        else:
            location = m.location(node, u)
            require(location == m.location(img, w), "location")
            data["location"] = location
    return data


def gaps(node, img, funcs, linked):
    def extent(image, va, n):
        f, = [f for f in image.fdes if f["start"] == va and f["end"] == va+n]
        return f
    rows = []
    for target, actual in [(0x3900d60, 631), (0x3d97a90, 677)]:
        if target == 0x3900d60:
            y = linked[target]
        else:
            # Follow the primary retain wrapper into its inner loop.
            x, base = 0x3ed36d0, linked[0x3ed36d0]
            require(m.dest(node.read(x, 745), x, 33) == target, "primary loop")
            y = m.dest(img.read(base, 745), base, 33)
        f, = [s for s in funcs if s["st_value"] == y]
        size = 389 if target == 0x3900d60 else 1265
        require(f["st_size"] == actual != size, "reassess gap")
        rows.append(dict(target=target, linked=y, symbol=f.name, target_fde=extent(node, target, size),
                         source_fde=extent(img, y, actual), compiled_hex=img.read(y, actual).hex()))
    return rows


def check(node, root):
    img = m.Image(root / "release/pending_prune")
    symbols = img.elf.get_section_by_name(".symtab")
    funcs = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    fn, = [s for s in funcs if "8maintain17" in s.name]
    personality, = [s["st_value"] for s in funcs if s.name == "rust_eh_personality"]
    loops = sorted(s["st_size"] for s in funcs if "10retain_mut17" in s.name)
    require(loops == [366, 502, 631, 677, 895], "retain sizes")
    rels = list(img.elf.get_section_by_name(".rela.text").iter_relocations())
    linked = {m.START: fn["st_value"]}
    rows = []
    for x, n in SIZES.items():
        y = linked[x]
        sym, = [s for s in funcs if s["st_value"] == y and s["st_size"] == n]
        a, b = node.read(x, n), img.read(y, n)
        t, left = unwind(node, x, x, 0x5cad7b0)
        p, right = unwind(img, y, x, personality)
        if x in (PENDING, vacant.ENTRY):
            left = (left[0], left[1] + bytes(4), left[2])
        require(left == right, f"unwind {x:x}")
        inventory = sorted((r for r in rels if y <= r["r_offset"] < y+n), key=lambda r: r["r_offset"])
        fields = []
        for (i, u, op), (j, w, verb), rel in zip(m.references(a, x), m.references(b, y), inventory, strict=True):
            require(i == j == rel["r_offset"]-y and op == verb and linked.setdefault(u, w) == w, "site")
            field = reference(node, img, symbols, rel, u, w)
            fields.append(dict(offset=i, width=4, target=u, linked=w, **field))
        q = compare(b, a, fields)
        require(q["relocation_qualified"] and q["equal_non_relocation_bytes"] == q["non_relocation_bytes"],
                f"mismatch {x:x}")
        row = dict(target=x, linked=y, size=n, symbol=sym.name, target_fde=t, source_fde=p,
                   target_sha256=digest(a), compiled_hex=b.hex(), fields=fields, comparison=q,
                   rejected=trees.controls(a, b, x, y, fields))
        if x == m.START:
            names = {r["offset"]: r["target"] for r in fields}
            routes = c.routes(a, x, t, names)
            require(len(names) == 31 and routes == c.routes(b, y, p, names) and len(routes) == 15, "pads")
            row["routes"] = routes
        rows.append(row)
    require(len(set(linked.values())) == len(linked), "alias")
    return dict(text_sha256=digest(img.elf.get_section_by_name(".text").data()), rows=rows,
                retain_sizes=loops, gaps=gaps(node, img, funcs, linked))


def control(node, path):
    img = m.Image(path)
    require(digest(img.elf.get_section_by_name(".text").data()) == trees.IMPLICIT, "16-unit drift")
    fn, = [s for s in img.elf.get_section_by_name(".symtab").iter_symbols() if "8maintain17" in s.name]
    va = fn["st_value"]
    parent = img.read(va, m.SIZE)
    expected = HERE.parent / "RE-001-agent-drop-3be847a" / "bodies.bin"
    require(parent == expected.read_bytes(), "original parent")
    results = []
    for x, offset, raw in [(c.PAIR, 0x1e3, 138), (c.SINGLE, 0x537, 142), (PENDING, 0x330, 812)]:
        y = m.dest(parent, va, offset)
        if x == PENDING:
            refs = [m.dest(img.read(y, 1030), y, i) for i in (991, 1012)]
            require(refs[0] == refs[1], "original destructor alias")
            y = refs[0]
        a, b = node.read(x, SIZES[x]), img.read(y, SIZES[x])
        frame = img.extent(y, len(b))
        require(sum(i == j for i, j in zip(a, b)) == raw, "original raw")
        offsets = [i for i, _, _ in m.references(b, y)]
        if x == PENDING:
            require(offsets == [i for i, _, _ in m.references(a, x)], "original drop fields")
            fields = {j for i in offsets for j in range(i, i+4)}
            diff = [i for i in range(len(a)) if a[i] != b[i] and i not in fields]
            require(len(diff) == 14, "original drop differences")
        else:
            require(offsets[:3] == [394, 454, 856], "original cursor fields")
        results.append(dict(target=x, linked=y, source_fde=frame, raw=raw, compiled_hex=b.hex(),
                            offsets=offsets, non_field_diff=diff if x == PENDING else None))
    return results


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = m.Image(m.ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "target digest")
    call = node.read(0x2be4149, 6)
    require(call[:2] == bytes.fromhex("ff15") and m.dest(call, 0x2be4149, 2) == 0x64e7908
            and node.relative[0x64e7908] == m.START, "maintenance caller")
    results = []
    for name in ("first", "second"):
        root = args.build / name
        results.append(dict(target_sha256=trees.SHA, original_text=trees.IMPLICIT,
                            controls=control(node, root / "original"), **check(node, root)))
    doc, repeat = results
    require(doc == repeat, "link drift")
    data = (json.dumps(doc, indent=2) + "\n").encode()
    record = HERE / "comparison.json"
    if args.write:
        record.write_bytes(data)
    require(record.read_bytes() == data, "record drift")
    print("node #115", trees.SHA)
    print("two 16-unit controls", trees.IMPLICIT)
    print("two 5-unit links", doc["text_sha256"])
    counts = Counter()
    for row in doc["rows"]:
        q = row["comparison"]
        print(hex(row["target"]), hex(row["linked"]), q["raw_equal_bytes"], "/", row["size"],
              "raw,", q["non_relocation_bytes"], "outside", len(row["fields"]), "fields,",
              row["rejected"], "controls")
        counts.update(size=row["size"], raw=q["raw_equal_bytes"], outside=q["non_relocation_bytes"],
                      fields=len(row["fields"]), rejected=row["rejected"])
    print(len(doc["rows"]), "distinct FDEs", dict(counts))
    for row in doc["controls"]:
        print("16-unit control", hex(row["target"]), row["raw"], "/", SIZES[row["target"]], "raw")
    print("5-unit retain sizes", doc["retain_sizes"])
    for row in doc["gaps"]:
        print("extent mismatch", hex(row["target"]), row["target_fde"]["end"] - row["target"],
              "vs", len(bytes.fromhex(row["compiled_hex"])))


if __name__ == "__main__":
    run()
