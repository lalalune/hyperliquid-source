"""RE-010 #3919. Follow the actual local and promoted symbols of one partition."""
import argparse
import json
import struct
import tempfile
from pathlib import Path

from census import CASES, HERE, ROOT, c, compare, event, flush, require, specialized

NODE, CHILD, EVENT, MAP, CURSOR = 0x277fc00, 0x230af10, 0x27815f0, 0x24722c0, 0x24432e0


def frame(elf, table, sym):
    refs = {table.get_symbol(r["r_info_sym"])["st_shndx"]: r["r_offset"]
            for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
            if r["r_info_type"] == 2 and not r["r_addend"]}
    at = refs[sym["st_shndx"]] - 8
    eh = elf.get_section_by_name(".eh_frame").data()
    n, back = struct.unpack_from("<II", eh, at)
    pos = at + 4 - back
    size, = struct.unpack_from("<I", eh, pos)
    lsda = elf.get_section_by_name(".gcc_except_table."+sym.name)
    require(struct.unpack_from("<IB", eh, at+12) == (sym["st_size"], 4 if lsda else 0), "FDE")
    if lsda:
        slot = "DW.ref.rust_eh_personality"
        require(refs[elf.get_section_index(lsda.name)] == at+17 and
                refs[elf.get_section_index(".data."+slot)] == pos+19, "LSDA and personality PC32")
        entry, = elf.get_section_by_name(".rela.data."+slot).iter_relocations()
        require((entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (0, 1, 0)
                and table.get_symbol(entry["r_info_sym"]).name == "rust_eh_personality", "personality")
    return eh[pos:pos+4+size], eh[at:at+4+n], lsda.data() if lsda else None


def locations(elf, table, ops):
    """Follow both the reference to Location and its pointer to navigate.rs."""
    result = {}
    for off, kind, _, name in ops:
        if kind != 2:
            continue
        obj, = table.get_symbol_by_name(name)
        sec = elf.get_section(obj["st_shndx"])
        require(obj["st_value"] == 0 and obj["st_size"] == sec.data_size == 24, "Location extent")
        rel, = elf.get_section_by_name(".rela"+sec.name).iter_relocations()
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (0, 1, 0), "path R_X86_64_64")
        path = table.get_symbol(rel["r_info_sym"])
        text = elf.get_section(path["st_shndx"]).data()
        require(path["st_value"] == 0 and path["st_size"] == len(text) == 96, "path extent")
        result[off] = (sec.data(), path.name, text)
    return result


def trees(im, row, func, frames, refs, target):
    """Place the object at its own field offsets. Never mask reordered code."""
    start = row["start"]
    cursor = start == CURSOR
    _, body, ops = func
    fields = [(i, *flush.FREE) for i in ((394, 454, 856, 904) if cursor else (51, 586, 669, 709))]
    unwrap = (9, "unwrap_failed", 0x64df830)
    fields += ([(911, 2, "anon.", 0x642fba8), (917, *unwrap), (926, 2, "anon.", 0x642fc20), (932, *unwrap)]
               if cursor else [(716, 2, "anon.", 0x642fba8), (722, *unwrap)])
    placed = bytearray(body)
    relative = im.relative()
    data = {}
    for (off, kind, add, name), (at, typ, role, dest) in zip(ops, fields, strict=True):
        require((off, kind, add) == (at, typ, -4) and role in name and body[off:off+4] == bytes(4),
                "tree operand")
        struct.pack_into("<i", placed, off, dest-start-off-4)
        if kind == 2:
            loc, symbol, path = refs[off]
            p = im.offset(dest)
            q = im.offset(0x43a956)
            line, column = (600, 48) if dest == 0x642fba8 else (198, 39)
            require(loc == struct.pack("<QQII", 0, 95, line, column)
                    and relative[dest] == 0x43a956 and loc[8:] == im.blob[p+8:p+24]
                    and path == im.blob[q:q+96] and path.endswith(b"/btree/navigate.rs\0"), "Location data")
            data[dest] = dict(source=loc.hex(), target=im.blob[p:p+24].hex(), path=path.hex(),
                              symbol=symbol, address=relative[dest])
    differences = [i for i, (x, y) in enumerate(zip(placed, target, strict=True)) if x != y]
    if not cursor:
        require(len(differences) == 14 and all(67 <= i < 75 or 428 <= i < 436 for i in differences),
                "map residual")
    else:
        require(placed[0x373:] == target[0x373:] and differences[0] == 23, "cursor suffix")
    cie, fde, lsda = frames
    c.START = start
    a, b = c.place_unwind(cie, fde, row, 0x64efa28)
    actual = c.frame(im.blob, im.offset(row["fde"]), len(body))
    for addr, raw in [(row["cie"], a), (row["lsda"], lsda)]:
        p = im.offset(addr)
        require(im.blob[p:p+len(raw)] == raw, "tree CIE or LSDA")
    changes = [i for i, (x, y) in enumerate(zip(b, actual, strict=True)) if x != y]
    require(not changes if not cursor else len(changes) == 2 and b[changes[0]:changes[0]+2] == b"\x5d\x03"
            and actual[changes[0]:changes[0]+2] == b"\xb6\x02", "tree CFI")
    print(hex(start), "placed", len(body)-len(differences), "of", len(body), "CIE", len(a),
          "LSDA", len(lsda), "FDE", len(b), "CFI differences", changes, "Locations", list(map(hex, data)))
    return dict(placed=placed.hex(), differences=differences, fields=fields, locations=data,
                cie=cie.hex(), placed_cie=a.hex(), fde=fde.hex(), placed_fde=b.hex(),
                target_fde=actual.hex(), cfi_changes=changes, lsda=lsda.hex())


def definitions(directory):
    result = {}
    for path in sorted((directory/"release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                rel = elf.get_section_by_name(".rela"+sec.name)
                if not rel:
                    continue
                local = sym["st_info"]["bind"] == "STB_LOCAL"
                key = sec.name if local else sym.name
                if not any(x in key for x in ("Node$GT$", "Owned$LT$T", "Event$GT$", "option..Option",
                                              "10dying_next17", "BTreeMap")):
                    continue
                require(key not in result and not sym["st_value"] and sym["st_size"] == sec.data_size,
                        "unique complete definition")
                ops = []
                for r in rel.iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    if not ref.name:
                        require(not ref["st_value"] and ref["st_info"]["type"] == "STT_SECTION", "section")
                    name = ref.name or elf.get_section(ref["st_shndx"]).name
                    ops.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                result[key] = (key, sec.data(), ops), frame(elf, table, sym), path.name, local, locations(elf, table, ops)
    return result


def build(directory, delta):
    directory.mkdir()
    probe = flush.prepare(directory, delta)
    src = probe/"exch/src/lib.rs"
    field = "Whole(Entry, [u64; 8])"
    src.write_text(src.read_text().replace(field, "Whole(Entry, [u64; 8], std::marker::PhantomPinned)"))
    specialized(probe)
    manifest = probe/"Cargo.toml"
    manifest.write_text(manifest.read_text().replace("units = 16", "units = 7"))
    result, helpers = flush.build(directory/"target", probe, "extra_case")
    defs = definitions(directory/"target")
    require(all(defs[key][0][1] == body for key, body in helpers.items()), "direct definitions")
    return result, helpers, defs


def verify(im, rows, addr, result, baseline):
    parent, helpers, defs = result
    rec = compare(im, rows, addr, (parent, helpers, {}))
    old, = [r for r in baseline["records"] if r["start"] == addr]
    require(rec["source_body_sha256"] == old["source_body_sha256"], "same parent body")
    keys = {a: g["symbol"] for a, g in rec["helpers"].items()}
    for src, dst, offsets in [(NODE, CHILD, [97, 209]), (EVENT, MAP, [186, 205, 220])]:
        ops = defs[keys[src]][0][2]
        links = [name for off, k, add, name in ops if k == 4 and name != "_Unwind_Resume"]
        require([off for off, k, _, name in ops if k == 4 and name != "_Unwind_Resume"] == offsets
                and len(set(links)) == 1 and links[0] in defs, "unique nested target")
        keys[dst] = links[0]
    require(defs[keys[NODE]][3] and not defs[keys[CHILD]][3]
            and defs[keys[NODE]][2] != defs[keys[CHILD]][2], "local vs promoted node")
    funcs = {a: defs[key][0] for a, key in keys.items()}
    require(funcs[NODE][1:] == funcs[CHILD][1:], "recursive call destinations")
    fields = {a: baseline["independent_helpers"][str(a)]["destinations"] for a in keys if a not in (CHILD, MAP)}
    fields[CHILD] = fields[NODE]
    linked = {}
    for start, key in keys.items():
        func, (cie, fde, lsda), obj, local, refs = defs[key]
        name, body, ops = func
        row, = [r for r in rows if r["start"] == start]
        if start in (CURSOR, MAP):
            p = im.offset(start)
            target = im.blob[p:p+row["end"]-start]
            diff = [i for i, (x, y) in enumerate(zip(body, target, strict=True)) if x != y]
            outside = [i for i in diff if all(not o <= i < o+4 for o, *_ in ops)]
            require((len(diff), len(outside)) == ((798, 770) if start == CURSOR else (38, 14)), "residual")
            if start == MAP:
                # The two independent moves appear in the opposite order.
                for offset in (0x43, 0x1ac):
                    require(body[offset:offset+8] == bytes.fromhex("b8000000004889df")
                            and target[offset:offset+8] == bytes.fromhex("4889dfb800000000"), "move order")
            print(hex(start), "raw differences", len(diff), "outside object fields", len(outside), "first", outside[0])
            detail = dict(symbol=name, row=row, operands=ops, target=target.hex(), differences=diff,
                          outside_object_fields=outside,
                          placement=trees(im, row, func, (cie, fde, lsda), refs, target))
        else:
            detail = event.check(im, start, funcs, [row], fields)
            if lsda:
                sizes = (36, 22) if start == EVENT else (28, 16)
                detail["frames"] = event.frames(im, start, row, cie, fde, lsda, sizes)
            else:
                detail["frames"] = flush.frames(im, row, cie, fde)
        detail.update(source=body.hex(), object=obj, local=local)
        linked[start] = detail
    rec["partition"] = linked
    return rec


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    rows = c.eh_frame_records(im.blob)[1]
    baseline = json.loads((HERE/"census.json").read_text())
    slots = {0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0, 0x64df4c0: 0x1680cab, 0x64df830: 0x1680c10}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()) and baseline["target_sha256"] == c.TARGET, "inputs")
    print("node115", c.TARGET, "seven CGUs")
    records = []
    for addr, (_, delta, *_) in CASES.items():
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            d = Path(tmp)
            result = build(d/"a", delta)
            require(result == build(d/"b", delta), "two builds")
            print(hex(addr), "two builds agree, delta", delta)
            records.append(verify(im, rows, addr, result, baseline))
    doc = dict(target_sha256=c.TARGET, slots=slots, records=records)
    archive = HERE/"partition.json"
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.save:
        archive.write_bytes(data)
    require(archive.read_bytes() == data, "partition archive")


if __name__ == "__main__":
    main()
