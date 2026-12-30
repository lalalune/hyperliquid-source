#!/usr/bin/env python3
"""Collect Rust LLVM, ET_REL and linked records. This step has no node input."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
import json
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

assert __debug__
HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-009-i3910-constructor-order"
sys.path.insert(0, str(OLD))
from capture import LLVM, LABELS, SHAPES, NAMES, SYMBOL, extract, intern, one, relocations, word

DESC = re.compile(r'(' + '|'.join(LABELS) + r'|GROUP)(?:17h[a-f0-9]+E)?(?:\.llvm\.\d+)?$')
STAGES = ("no-opt", "thin-lto-after-import", "thin-lto-after-pm")


def name(text):
    return intern(NAMES, text)


def ir(path, expected):
    result = {}
    for stage in STAGES:
        data = check_output([LLVM / "llvm-dis", path.with_suffix("."+stage+".bc"), "-o", "-"], text=True)
        definitions = [SYMBOL.search(s).group(1) for s in data.splitlines() if s.startswith("define ")]
        order = [n for n in definitions if n in expected]
        assert set(order) == expected
        result[stage] = [name(n) for n in order]
    return result


def collect(directory, include):
    linked = ELFFile((directory/"inspection").open("rb"))
    add = {r["r_offset"]: r["r_addend"] for r in linked.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    text = linked.get_section_by_name(".text")
    start = text["sh_addr"]
    code = text.data()
    def dest(at):
        assert code[at-start-1] in (0xe8, 0xe9)
        return at + 4 + word(code, at-start)
    hdr = linked.get_section_by_name(".eh_frame_hdr")
    base = hdr["sh_addr"]
    assert hdr.data()[:4] == b"\1\x1b\3\x3b"
    frames = {base+p: base+f for p, f in struct.iter_unpack("<ii", hdr.data()[12:])}
    eh = linked.get_section_by_name(".eh_frame")
    data = eh.data()
    funcs, roots = {}, {}
    by_pc = {}
    for s in linked.get_section_by_name(".symtab").iter_symbols():
        at, n = s["st_value"], s["st_size"]
        if s["st_info"]["type"] == "STT_FUNC":
            funcs[s.name] = (at, n)
            if n:
                assert by_pc.setdefault(at, n) == n
        m = DESC.search(s.name)
        if m:
            role = m[1]
            assert role not in roots and n == (8 if role == "GROUP" else 24)
            roots[role] = dict(label=name(s.name), slot=at, pointers=[add[at+i] for i in range(0, n, 8)])
    for root in roots.values():
        root["sizes"] = [by_pc[a] for a in root["pointers"]]
        pc = root["pointers"][0]
        fde = frames[pc]
        n, distance, ref, size, ext, ls = struct.unpack_from("<iiiiBi", data, fde-eh["sh_addr"])
        assert fde + 8 + ref == pc and size == root["sizes"][0] and ext == 4
        root.update(fde=fde, length=n+4, cie=fde+4-distance, lsda=fde+17+ls)
    record = dict(roots=roots)
    if not include:
        return record
    objects = sorted(directory.glob("inspection.inspection.*.rcgu.o"))
    assert objects
    labels = {json.loads(list(NAMES)[root["label"]]): role for role, root in roots.items()}
    keep = {}
    for path in objects:
        obj = ELFFile(path.open("rb"))
        for sec in obj.iter_sections():
            label = sec.name.removeprefix(".data.rel.ro.")
            if label not in labels:
                continue
            role = labels[label]
            entry = roots[role]
            assert "symbols" not in entry
            entry["root_object"] = path.name
            refs = relocations(obj, sec.name)
            symbols = []
            assert len(refs) == len(entry["pointers"])
            for i, (at, n) in enumerate(zip(entry["pointers"], entry["sizes"], strict=True)):
                kind, addend, symbol = refs[8*i]
                assert kind == 1 and addend == 0
                sym = symbol.removeprefix(".text.")
                assert funcs[sym] == (at, n)
                symbols.append(name(sym))
                if i < 2:
                    assert sym not in keep
                    keep[sym] = role, i
            entry["symbols"] = symbols
    assert all("symbols" in r for r in roots.values())
    opened = {s for s, (k, i) in keep.items() if not i and k != "GROUP"}
    units, sections = {}, {}
    for path in objects:
        obj = ELFFile(path.open("rb"))
        order = [s.name[6:] for s in obj.iter_sections() if s.name.startswith(".text.") and s.name[6:] in keep]
        if not order:
            continue
        assert sorted(order, key=lambda n: funcs[n][0]) == order
        routes = [s for s in order if s in opened]
        unit = dict(order=[name(s) for s in order])
        if routes:
            unit["ir"] = ir(path, set(routes))
            assert all(stage == [name(s) for s in routes] for stage in unit["ir"].values())
        units[path.name] = unit
        for sym in order:
            at, size = funcs[sym]
            entry = extract(obj, sym)
            shape = json.loads(list(SHAPES)[entry[0]])
            before = bytes.fromhex(shape["body"])
            final = bytearray(code[at-start:at-start+size])
            raw = final.hex()
            if sym in opened:
                role = keep[sym][0]
                root = roots[role]
                ix = root["fde"] - eh["sh_addr"]
                f = data[ix:ix+root["length"]]
                ex = linked.get_section_by_name(".gcc_except_table")
                i = root["lsda"] - ex["sh_addr"]
                lsda = bytes.fromhex(shape["lsda"])
                tail = bytes.fromhex(shape["fde_tail"])
                assert f[:4].hex() == shape["fde_head"]
                assert f[12:17] == tail[4:9] and f[21:] == tail[13:]
                assert ex.data()[i:i+len(lsda)] == lsda
            fields = shape["fields"]
            for off, _, _ in fields:
                final[off:off+4] = bytes(4)
            assert final == before
            sections[str(name(sym))] = dict(unit=path.name, object=entry, linked_sha256=sha256(bytes.fromhex(raw)).hexdigest())
    assert len(sections) == len(keep)
    record.update(units=units, sections=sections)
    if "GROUP" in roots:
        g = roots["GROUP"]["pointers"][0]
        record["constructor"] = {str(i): dest(g+i) for i in (39, 60, 267, 280, 295, 308)}
    edges = {}
    for role in LABELS:
        if role not in roots:
            continue
        r, d, _ = roots[role]["pointers"]
        n = roots[role]["sizes"][1]
        offsets = {153: (85, 135), 139: (78, 121)}[n]
        targets = [dest(r+1038)] + [dest(d+i) for i in offsets]
        assert len(set(targets)) == 1
        edges[role] = targets[0]
    record["tree"] = edges
    return record


def menu(base):
    cases = {}
    for group in ("result", "second", "clean"):
        for path in sorted((base/group).glob("*")):
            if not (path/"inspection").is_file():
                continue
            tag = group+"/"+path.name
            full = path.name in {"private-bin", "private-reverse-bin", "writer-bin", "erased-bin",
                                 "writer-erased-bin", "cut-bin", "private-v0-bin"}
            print("capture", tag, "full" if full else "linked only", flush=True)
            cases[tag] = collect(path, full)
    out = dict(names=[json.loads(k) for k in NAMES], shapes=[json.loads(k) for k in SHAPES], builds=cases)
    data = json.dumps(out, separators=(",", ":")) + "\n"
    (base/"links.json").write_text(data, encoding="utf-8")
    print("links.json", sha256(data.encode()).hexdigest(), len(data), "bytes")


if __name__ == "__main__":
    menu(Path(sys.argv[1]).resolve())
