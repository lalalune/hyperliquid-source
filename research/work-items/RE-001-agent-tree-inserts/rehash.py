"""Check the two reserve_rehash destinations in one maintenance ELF."""
import argparse
import json
from pathlib import Path

import vacant
import verify as trees
from byte_progress import compare, digest, require

m = trees.m
SLOTS = {**vacant.SLOTS, 0x64df870: 0x1681dc0, 0x64df6b8: 0x1680e80}
TAGS = {**vacant.TAGS, 0x64df870: "panic_const_mul_overflow", 0x64df6b8: "panic_fmt"}
IMPORTS = {0x64df750: "memset", 0x64df568: "memmove"}
TEXT = {0x454f80: bytes([128])*16, 0x7be711: b"Hash table capacity overflow",
        0x7be6e9: b"internal error: entered unreachable code"}
CLEANUP = {0x3ddd030: ("prepare_resize", 162, 160), 0x3ddcee0: ("rehash_in_place", 286, 286)}


def unwind(img, va, n, length, personality):
    frame = img.extent(va, n)
    cie, fde = (bytes.fromhex(frame[key]) for key in ("cie_hex", "fde_hex"))
    slot = m.dest(cie, frame["cie"], 19) - 4
    require(img.relative[slot] == personality, "personality")
    table = img.read(frame["lsda"], length)
    require(table[:5] == bytes([255, 155, length-3, 1, 57 if n == 1084 else 67]), "LSDA header")
    frame.update(slot=slot, personality=personality, lsda_hex=table.hex())
    return frame, (cie[:19]+cie[23:], fde[12:17]+fde[21:], table)


def analyse(node, path, allocator=False, *, range_caller=None):
    previous = vacant.analyse(node, path, rehash=True, range_caller=range_caller)
    img = m.Image(path)
    syms = img.elf.get_section_by_name(".symtab")
    funcs = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    personality, = [s["st_value"] for s in funcs if s.name == "rust_eh_personality"]
    rels = {r["r_offset"]: r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()}
    mapped, records = {}, []
    # The wrapper verifier also checks the indirect call through r13.
    roots = []
    for start, (_, _, n, role) in m.family.PATHS.items():
        loop, = [s["st_value"] for s in funcs if "10retain_mut17" in s.name and s["st_size"] == n]
        size, _, sites = m.family.layout(start)
        off = min(sites)
        base, = [s["st_value"] for s in funcs if "15retain_in_order17" in s.name and s["st_size"] == size
                 and m.dest(img.read(s["st_value"], size), s["st_value"], off) == loop]
        field, = [k for k, val in sites.items() if val == m.family.REHASH]
        roots.append((start, base, field, m.family.REHASH))
    roots.append((vacant.ENTRY, previous["rows"][0]["linked"], 218, 0x64e63d0))
    callees, slots = {}, {}
    for x, y, off, slot in roots:
        require(m.dest(node.read(x, off+4), x, off) == slot, "node slot")
        w = m.dest(img.read(y, off+4), y, off)
        slots.setdefault(slot, []).append(w)
        require(callees.setdefault(slot, img.relative[w]) == img.relative[w], "shared reserve body")
    require(len(set(slots[m.family.REHASH])) == 5, "retain GOT layout")
    bodies = bytearray()
    plans = [(m.family.REHASH, 0x3edbd80, 1084, 64), (0x64e63d0, 0x3ee2470, 1953, 76)]
    if allocator:
        plans.extend((None, x, n, 0) for x, (_, n, _) in CLEANUP.items())
    for slot, x, n, length in plans:
        if slot is not None:
            y = callees[slot]
            aliases = [s for s in funcs if s["st_value"] == y and "14reserve_rehash17" in s.name]
            require(node.relative[slot] == x and len(aliases) == len(slots[slot]) and
                    all(s["st_size"] == n for s in aliases), "reserve aliases")
            t, left = unwind(node, x, n, length, 0x5cad7b0)
            p, right = unwind(img, y, n, length, personality)
            require(left[0] == right[0] and left[1] + bytes(4 if n == 1953 else 0) == right[1]
                    and left[2] == right[2], "unwind mismatch")
        else:
            y = mapped[x]
            for parent in records[:2]:
                refs = [r["linked"] for r in parent["fields"] if r["target"] == x]
                require(refs == [y] * (2 if x == 0x3ddd030 else 1), "shared cleanup")
            aliases = [s for s in funcs if s["st_value"] == y and CLEANUP[x][0] in s.name]
            require(len(aliases) == 1 and aliases[0]["st_size"] == n, "cleanup body")
            t, left = trees.unwind(node, x, n, 0, None)
            p, right = trees.unwind(img, y, n, 0, None)
            require(left == right, "cleanup CIE/CFI")
        a, b = node.read(x, n), img.read(y, n)
        rows = []
        for (i, u, op), (j, w, verb) in zip(m.references(a, x), m.references(b, y), strict=True):
            require(i == j and op == verb and mapped.setdefault(u, w) == w, "reference")
            rel = rels[y+i]
            kind, add = rel["r_info_type"], rel["r_addend"]
            sym = syms.get_symbol(rel["r_info_sym"])
            row = dict(offset=i, width=4, type=kind, addend=add, symbol=sym.name,
                       symbol_va=sym["st_value"], target=u, linked=w)
            if u in SLOTS or u in IMPORTS:
                require(kind == 9 and add == -4, "GOTPCREL")
                if u in IMPORTS:
                    require(sym.name == IMPORTS[u], "import")
                    trees.filt.imported(node, u, sym.name)
                    trees.filt.imported(img, w, sym.name)
                else:
                    require(node.relative[u] == SLOTS[u] and img.relative[w] == sym["st_value"]
                            and TAGS[u] in sym.name, "GOT destination")
                    row.update(node_helper=SLOTS[u], linked_helper=img.relative[w])
            elif u == m.PLT:
                require(kind == 4 and add == -4 and sym.name == "_Unwind_Resume", "PLT")
                m.primary.resume(node, u)
                m.primary.resume(img, w)
            elif u in CLEANUP:
                name, size, built = CLEANUP[u]
                require(kind == 4 and sym["st_value"] + add + 4 == w, "local PLT32")
                child, = [f for f in funcs if f["st_value"] == w and name in f.name]
                if allocator:
                    built = size
                    if u == 0x3ddd030:
                        require("allocator_api2..stable..alloc..global..Global" in child.name, "allocator")
                require(child["st_size"] == built, "guard symbol")
                for image, va, count in [(node, u, size), (img, w, built)]:
                    f, = [f for f in image.fdes if f["start"] == va]
                    require(f["end"] == va + count, "guard size")
                row.update(cleanup=child.name, target_size=size, source_size=built)
            else:
                require(kind == 2 and sym["st_value"] + add + 4 == w, "PC32")
                if u in TEXT:
                    data = TEXT[u]
                    require(node.read(u, len(data)) == img.read(w, len(data)) == data, "literal")
                    row["bytes"] = data.hex()
                else:
                    row["location"] = m.location(node, u)
                    require(row["location"] == m.location(img, w), "panic coordinates")
            rows.append(row)
        require(sorted(k-y for k in rels if y <= k < y+n) == [r["offset"] for r in rows], "coverage")
        records.append(dict(start=x, linked=y, aliases=sorted(s.name for s in aliases), target_frame=t, source_frame=p,
                            target_sha256=digest(a), compiled_sha256=digest(b), source_offset=len(bodies),
                            fields=rows, rejected=trees.controls(a, b, x, y, rows), comparison=compare(b, a, rows)))
        bodies.extend(b)
    require(len(mapped) == len(set(mapped.values())), "alias")
    metrics = previous["metrics"] + [r["comparison"] for r in records]
    totals = {k: sum(c[k] for c in metrics) for k in ("bytes", "raw_equal_bytes",
              "equal_non_relocation_bytes", "non_relocation_bytes", "relocation_bytes")}
    if range_caller is not None:
        return previous["range_records"] + records, totals
    return dict(target_sha256=trees.SHA, totals=totals, text_sha256=previous["text_sha256"], roots=roots, linked_slots=slots,
                previous=previous["previous"] + [(r["start"], r["linked"], digest(bytes.fromhex(r["compiled_hex"])))
                                                 for r in previous["rows"][:2]], records=records), bytes(bodies)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--allocator", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = m.Image(m.ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "node")
    a, b = [analyse(node, args.directory / k / "release/pending_prune", args.allocator) for k in ("first", "second")]
    require(a == b, "drift")
    doc, bodies = a
    print("node #115", trees.SHA)
    print("two builds", doc["text_sha256"], len(doc["previous"]), "prior bodies rechecked")
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), hex(r["linked"]), c["bytes"], "bytes", c["raw_equal_bytes"], "raw",
              c["equal_non_relocation_bytes"], "outside", len(r["fields"]), "fields", r["rejected"], "rejected")
    print(18 + len(doc["records"]), "distinct target bodies", doc["totals"])
    stem = "allocator" if args.allocator else "rehash"
    for name, data in ((stem + ".bin", bodies), (stem + ".json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.write:
            (trees.HERE / name).write_bytes(data)
        require((trees.HERE / name).read_bytes() == data, "drift " + name)


if __name__ == "__main__":
    main()
