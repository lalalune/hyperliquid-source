"""Bind the seven outstanding file-utils operands without registering another copy."""
import json
from pathlib import Path
import struct

from byte_progress import compare, digest, require

REMOVE = 0x1502B80
PRIOR = Path(__file__).resolve().parents[2] / "RE-009-node115-file-utils"
OBJECTS = (123, 197, 408, 471, 478)
SITES = [[0,209,None,0], [209,350,503,0], [350,461,None,0],
         [461,498,503,0], [506,516,524,1], [516,530,None,0]]
NUL = b"file name contained an unexpected NUL byte"
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
MESSAGE = b"\x16remove_file_if_exists \xc0\x02: \xc0\x00"
HELPERS = {0x5CAD750: [0x64E0A38, 0x64DFFC8],
           0x14CE760: [0x64E0120, 0x63FA498, 0x43B857, 0x64DF6F0, 0x464CAB],
           0x1568980: [0x63FE330, 0x64DF830, 0x64DFFD0],
           0x155FD80: [0x63FE330, 0x64DF830, 0x64DFFD0]}


def units(folder, build):
    return [build(p.read_bytes()) for p in sorted(folder.glob("daily.*.rcgu.o"))
            if p.name.startswith(("daily.calendar.", "daily.std-", "daily.node115_base-"))]


def function(objects):
    (owner, name), = [(o, n) for o in objects for n in o.functions if "21remove_file_if_exists" in n]
    return owner, name


def definition(objects, label):
    (owner, section, value), = [(o, s, v) for o in objects for n, s, v in o.symbols
                                if n == label and s in o.data and s]
    return owner, section, value


def read_build(folder, build):
    objects = units(folder, build)
    owner, name = function(objects)
    raw, fields = owner.functions[name]
    key = ".gcc_except_table."+name
    require(not list(owner.operands(key)), "removal LSDA has relocations")
    doc = dict(source=raw.hex(), relocations=fields, lsda=owner.data[key].hex(),
               operands=[], material=[], helpers=[])
    callbacks = []
    for p, k, add, (sym, sec, at) in owner.operands(".text."+name):
        doc["operands"].append([p, k, add, sym])
        if p == 308:
            callbacks.append((0x14CE760, sym))
        if p in (276, 320):
            text = MESSAGE if p == 276 else b"\xc0\0"
            require(owner.data[sec][at:at+len(text)] == text, f"removal template {p}")
        if p == 408:
            callbacks.append((0x5CAD750, sym))
        if p not in OBJECTS or p == 408:
            continue
        o, section, value = definition(objects, sym)
        require(value == 0, "data section start")
        row = dict(offset=p, data=o.data[section].hex(), references=[])
        for i, kind, a, (label, _, _) in o.operands(section):
            require((kind, a) == (1, 0), "data pointer")
            row["references"].append([i, label])
            if p in (123, 478):
                obj, s, v = definition(objects, label)
                size = len(NUL if p == 123 else PATH)
                row["literal"] = obj.data[s][v:v+size].hex()
            if p == 197:
                code, _ = o.functions[label.removeprefix(".text.")]
                row["initializer"] = code.hex()
            if p == 471:
                callbacks.append(({24: 0x1568980, 32: 0x155FD80}[i], label))
        doc["material"].append(row)
    for addr, sym in callbacks:
        o, sec, v = definition(objects, sym)
        code, fields = o.functions[sym]
        require(v == 0 and o.data[sec] == code, "helper section")
        doc["helpers"].append(dict(address=addr, symbol=sym, source=code.hex(), relocations=fields))
    return doc


def verify(im, doc, api, fde, sites):
    read, dest = api["read"], api["destination"]
    old = json.loads((PRIOR/"match.json").read_bytes())["records"][1]
    start = old["source_offset"]
    raw = bytes.fromhex(doc["source"])
    target = read(im, REMOVE, 530)
    require(digest(raw) == old["source_body_sha256"] and digest(target) == old["target_body_sha256"]
            and (PRIOR/"rebuilt.bin").read_bytes()[start:start+530] == raw, "file-utils section")
    expected = [123, 197, 408, 442, 464, 471, 478]
    require([x["offset"] for x in old["relocations"] if not x["bound"]] == expected,
            "original unresolved references")
    masks = doc["relocations"]
    score = compare(raw, target, masks)
    require(score["relocation_qualified"] and score["raw_equal_bytes"] == 429, "unlink body")
    symbols = {}
    for field, info, ref in zip(masks, doc["operands"], old["relocations"], strict=True):
        p, kind, add, sym = info
        require(field == dict(offset=p, kind=kind, addend=add) and
                (p, kind, add) == (ref["offset"], ref["type"], ref["addend"]), "unlink fields")
        # match.json gives the symbol base. Two PC32 addends index +24 into the cell.
        address = int(ref["destination"], 16)
        require(dest(REMOVE, target, field) == address+add+4, f"unlink destination {p}")
        symbols[p] = sym
    require(symbols[197] == symbols[442] == symbols[464] and
            "build_mode9ARGUMENTS" in symbols[442] and "unix6unlink" in symbols[408]
            and "LimitedDisplay" in symbols[308], "removal symbols")
    require(fde["lsda"] == 0x175CE0 and bytes.fromhex(doc["lsda"]) == read(im, 0x175CE0, 48)
            and api["regions"](REMOVE, sites) == SITES, "removal exception table")
    require(read(im, 0x44A8B1, len(MESSAGE)) == MESSAGE and read(im, 0x43B857, 2) == b"\xc0\0"
            and read(im, 0x464CAB, 5) == b"[...]", "diagnostic and limit marker")
    specs = {
        123: (0x64C2FB8, struct.pack("<3Q", 0, 42, 20), [(0, 0x948F33)]),
        197: (0x64F01C0, struct.pack("<4Q", 0, 0, 0, 3), [(0, 0x1568DE0)]),
        471: (0x63FE250, struct.pack("<5Q", 0, 8, 8, 0, 0), [(24, 0x1568980), (32, 0x155FD80)]),
        478: (0x63FE278, struct.pack("<QQII", 0, len(PATH), 219, 20), [(0, 0x44E31F)]),
    }
    for row, (p, (addr, data, refs)) in zip(doc["material"], specs.items(), strict=True):
        require(row["offset"] == p and bytes.fromhex(row["data"]) == data ==
                read(im, addr, len(data)), f"descriptor {p}")
        for (off, label), (i, va) in zip(row["references"], refs, strict=True):
            require(off == i and im.relative()[addr+i] == va, f"descriptor slot {p}")
            if p in (123, 478):
                expected = NUL if p == 123 else PATH
                require(bytes.fromhex(row["literal"]) == read(im, va, len(expected)) == expected,
                        f"descriptor literal {p}")
            elif p == 197:
                require("call_once" in label and len(bytes.fromhex(row["initializer"])) == 2448
                        and im.exact_fde(va)[1]-va == 2364, "initializer extent")
            else:
                require(any(h["symbol"] == label and h["address"] == va for h in doc["helpers"]),
                        "Once callback pointer")
    require([h["address"] for h in doc["helpers"]] == [0x14CE760, 0x5CAD750, 0x1568980, 0x155FD80],
            "removal callbacks")
    for h in doc["helpers"]:
        addr = h["address"]
        code = bytes.fromhex(h["source"])
        linked = read(im, addr, im.exact_fde(addr)[1]-addr)
        ms = h["relocations"]
        require(compare(code, linked, ms)["relocation_qualified"] and
                [dest(addr, linked, field) for field in ms] == HELPERS[addr],
                f"callback body or references at {addr:#x}")
    return score
