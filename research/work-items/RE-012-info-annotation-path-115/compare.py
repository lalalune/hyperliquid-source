"""RE-012 #3921. Check the two-crate annotation path on node #115 without execution."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "RE-012-info-annotation-collector-115/compare.py"))
q, timing = base["q"], base["timing"]
require, place = q["require"], base["place"]
FIND, PROJECT, TREE = base["FIND"], base["PROJECT"], 0x2391040
DESTROY, SLOT = base["DROP"][2], 0x64E4DD8
PLAN = dict(base["PLAN"])
PLAN[FIND] = (351, "8find_map17", [
    ("excluded", 9, 0x64E4EC8), ("4next17", 4, TREE),
    ("9copy_note17", 9, SLOT), (".data.rel.ro", 2, 0x64768D8),
    ("13unwrap_failed", 9, 0x64DF830)])
PLAN[TREE] = (552, "4next17", [
    ("anon.", 2, 0x642FBC0), ("13unwrap_failed", 9, 0x64DF830),
    ("anon.", 2, 0x642E318), ("13unwrap_failed", 9, 0x64DF830)])
PLAN[DESTROY] = (157, "7destroy17", [base["FREE"]] * 4)


def objects(build):
    found = {}
    tags = {va: row[1] for va, row in PLAN.items()}
    for path in sorted((build / "rows").glob("rows.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or sym["st_info"]["type"] != "STT_FUNC":
                continue
            for va, tag in tags.items():
                if tag not in sym.name:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(va not in found and sym["st_value"] == 0 and
                        sym["st_size"] == sec["sh_size"], "complete unique symbol")
                found[va] = (elf, sec, sym.name)
    require(found.keys() == tags.keys(), "missing symbol")
    return found


def location(node, elf, sec):
    # Follow the object's PC32 to the Location, then its absolute source pointer.
    sym, = [s for _, k, _, _, s in timing["relocations"](elf, sec.name) if k == 2]
    data = elf.get_section(sym["st_shndx"])
    (offset, kind, _, addend, path), = timing["relocations"](elf, data.name)
    require((offset, kind, addend) == (0, 1, 0), "location path relocation")
    raw = data.data()
    ptr, length, line, col = struct.unpack("<QQII", raw)
    source = elf.get_section(path["st_shndx"]).data()[path["st_value"]:][:length]
    require((ptr, source, line, col) == (0, b"research/work-items/RE-012-info-annotation-path-115/rows.rs",
                                       99, 53), "probe location")
    target = node.read(0x64768D8, 24, ".data.rel.ro")
    require(struct.unpack("<QQII", target) == (0, 19, 119, 33) and
            node.read(0x432B6F, 19, ".rodata") == b"l1/src/spot_meta.rs", "target location")
    return dict(raw=raw.hex(), source=source.decode(), target=target.hex(),
                target_path="l1/src/spot_meta.rs", equal=False)


def tree_locations(node, elf, sec):
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn").data()
    anchors = [0x642FBC0, 0x642E318]
    pointers = [(a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn) if a in anchors]
    require(sorted(pointers) == [(a, 8, 0x43A956) for a in sorted(anchors)], "navigate pointers")
    source = node.read(0x43A956, 95, ".rodata")
    require(source == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/"
            b"library/alloc/src/collections/btree/navigate.rs", "tree source")
    symbols = [s for _, k, _, _, s in timing["relocations"](elf, sec.name) if k == 2]
    locations = []
    for sym, va, pos in zip(symbols, anchors, [(534, 47), (161, 36)], strict=True):
        data = elf.get_section(sym["st_shndx"])
        (offset, kind, _, addend, path), = timing["relocations"](elf, data.name)
        require((offset, kind, addend) == (0, 1, 0), "tree path reference")
        obj = elf.get_section(path["st_shndx"]).data()[path["st_value"]:][:95]
        raw = node.read(va, 24, ".data.rel.ro")
        require(obj == source and raw == data.data() == struct.pack("<QQII", 0, 95, *pos),
                "tree Location")
        locations.append(dict(address=hex(va), source=source.decode(), raw=raw.hex()))
    return locations


def frame(node, va, elf, sec):
    if va != PROJECT:
        record = timing["helper_frame"](node, elf, sec, va)
        require(record["cfi"] == record["target_cfi"], "exact CFI")
        return record
    obj = timing["frame"](elf, sec)
    sites, encoded = node.sites(va)
    require(obj["cfi"] == node.cfi(va).hex(), "projection CFI")
    require(sites[:2] == [[0, 170, 0, 0], [170, 17, 282, 0]] and
            obj["sites"] == [[0, 174, 0, 0], [174, 13, 282, 0]] + sites[2:] and
            sec.data()[170:174] == bytes.fromhex("4983c430"), "projection LSDA")
    for i in node.instructions(va):
        if i.mnemonic == "call":
            pos = i.address - va
            require(base["landing"](sites, pos) == base["landing"](obj["sites"], pos),
                    "projection call unwind action")
    return dict(**obj, target_sites=sites, target_site_bytes=encoded,
                target_cfi=node.cfi(va).hex())


def compare(node, found, va):
    elf, sec, name = found[va]
    size, _, plan = PLAN[va]
    raw, target = sec.data(), node.code(va)
    require(len(raw) == size == len(target), "extent")
    fields = []
    for rel, (tag, kind, dest) in zip(timing["relocations"](elf, sec.name), plan, strict=True):
        off, k, symbol, addend, s = rel
        require(k == kind and tag in symbol and addend == -4 and
                raw[off:off+4] == bytes(4), "RELA")
        callee = PROJECT if dest == SLOT else dest
        if callee in found:
            other, body, definition = found[callee]
            if s["st_info"]["type"] == "STT_SECTION":
                require(elf is other and elf.get_section(s["st_shndx"]).name == body.name,
                        "local section target")
            else:
                require(symbol == definition, "cross-object definition")
        fields.append(dict(offset=off, symbol=symbol, kind=k, addend=addend, dest=hex(dest),
                           definition=hex(callee) if callee in found else None))
    require(place(va, raw, fields) == target, "placement")
    for i, f in enumerate(fields):
        bad = fields.copy()
        bad[i] = dict(f, dest=hex(int(f["dest"], 16) + 1))
        require(place(va, raw, bad) != target, "wrong destination")
    require(place(va, bytes([raw[0] ^ 1]) + raw[1:], fields) != target, "changed opcode")
    count = sum(a == b for a, b in zip(raw, target))
    print(f"{va:#x} {count}/{size} raw, {len(fields)} fields, {size}/{size} placed")
    return dict(start=hex(va), end=hex(va+size), name=name, fde=node.frame(va),
                raw=raw.hex(), target=target.hex(), fields=fields, raw_equal=count,
                placed_equal=size, unwind=frame(node, va, elf, sec))


def drop_control(node):
    code = {i.address: i for i in node.instructions(DESTROY)}
    require(code[0x2311380].op_str == "rsi, qword ptr [rbx + 0x30]" and
            code[0x2311384].mnemonic == "test" and code[0x2311384].op_str == "rsi, rsi" and
            code[0x2311387].mnemonic == "jle" and code[0x2311387].op_str == "0x2311395",
            "signed capacity test")
    caps = [1 << 63, 0, 1, (1 << 63) - 1]
    skip = [struct.unpack("<q", struct.pack("<Q", v))[0] <= 0 for v in caps]
    require(skip == [True, True, False, False] and skip != [v == 0 for v in caps],
            "absence, empty, allocated")
    return dict(capacity=caps, skip=skip)


def classifier(node):
    # Independent RE-010 object. Do not link it against the opaque argument type.
    packet = HERE.parent / "RE-010-node115-admission-spot-classes"
    checks = runpy.run_path(str(packet / "verify.py"))
    record = json.loads((packet / "records.json").read_text(encoding="utf-8"))
    token, = [r for r in record["records"] if r["name"] == "class_token"]
    va, slot = token["start"], token["slot"]
    require(record["target_sha256"] == q["SHA"] and (va, slot) == (0x3C07600, 0x64E4EC8)
            and base["SLOTS"][slot] == va, "classifier identity")
    start = token["source_offset"]
    raw = bytes.fromhex((packet / "rebuilt.hex").read_text(encoding="utf-8"))[start:start+416]
    target = node.code(va)
    require(q["sha"](raw) == token["source_body_sha256"] and
            q["sha"](target) == token["target_body_sha256"], "classifier hashes")
    metrics, dests = checks["check_root"]("class_token", target, raw, token["relocations"])
    edges = [dict(r, dest=hex(d)) for r, d in zip(token["relocations"], dests, strict=True)]
    require(place(va, raw, edges) == target and metrics == token["comparison"], "class_token")
    code = {i.address: i for i in node.instructions(FIND)}
    load = code[0x294CB20]
    require(load.address + load.size + load.disp == slot and load.op_str.startswith("rbp,"),
            "classification slot load")
    flow = [(0x294CB1C, "lea", "r12, [rbx + 0x48]"),
            (0x294CB8D, "mov", "r13, qword ptr [rdx]"),
            (0x294CB90, "mov", "rdi, r12"), (0x294CB93, "mov", "rsi, r13"),
            (0x294CB96, "call", "rbp"), (0x294CB98, "test", "al, al"),
            (0x294CB9A, "jne", "0x294cb30")]
    for address, op, args in flow:
        i = code[address]
        require((i.mnemonic, i.op_str) == (op, args), "class consumption")
    skipped = [v for v in range(256) if v & v]
    require(skipped == list(range(1, 256)) and skipped != [1], "both nonzero classes")
    return dict(slot=hex(slot), frame=node.frame(va), target=target.hex(), raw=raw.hex(),
                fields=edges, metrics=metrics, flow=flow, skip_count=len(skipped))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = q["Image"](q["NODE"])
    found = objects(args.build)
    records = [compare(node, found, va) for va in PLAN]
    edges = [f for r in records for f in r["fields"] if f["definition"]]
    require(len(edges) == 13, "internal edges")
    result = dict(target_sha256=q["SHA"], records=records,
                  separate_classifier=classifier(node),
                  tree_locations=tree_locations(node, *found[TREE][:2]),
                  location=location(node, *found[FIND][:2]), bindings=base["bindings"](node),
                  controls=base["boundaries"](node), optional_drop=drop_control(node))
    text = json.dumps(result, sort_keys=True, indent=2) + "\n"
    out = HERE / "comparison.json"
    if args.write:
        out.write_text(text, encoding="utf-8")
    require(out.read_text(encoding="utf-8") == text, "replay differs")
    print(q["SHA"], "10 placed,", len(edges), "internal edges")


if __name__ == "__main__":
    main()
