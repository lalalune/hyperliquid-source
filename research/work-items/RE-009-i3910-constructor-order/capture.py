#!/usr/bin/env python3
"""Read compiler bitcode, ET_REL and the linked fixture. No target ELF input."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
import json
import re
import struct
import sys

from elftools.elf.elffile import ELFFile
from variants import CASES, LABELS, generate

assert __debug__
HERE = Path(__file__).resolve().parent
LLVM = Path(check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip()).parent / "bin"
SHAPES = {}
NAMES = {}
SYMBOL = re.compile(r'@"?([-_.a-zA-Z0-9$]+)"?')
DATA = re.compile(r'9rpc_index\d+(' + '|'.join(LABELS + ("GROUP",)) + r')(?:17h[a-f0-9]+E)?$')


def one(xs):
    x, = xs
    return x


def intern(mapping, record):
    key = json.dumps(record, separators=(",", ":"))
    return mapping.setdefault(key, len(mapping))


def word(b, i):
    return struct.unpack_from("<i", b, i)[0]


def frame(b, at):
    return b[at:at+4+word(b, at)]


def relocations(elf, section):
    rel = elf.get_section_by_name(".rela"+section)
    symbols = elf.get_section(rel["sh_link"])
    rows = {}
    for r in rel.iter_relocations():
        token = symbols.get_symbol(r["r_info_sym"])
        label = token.name or elf.get_section(token["st_shndx"]).name
        off = r["r_offset"]
        assert off not in rows
        rows[off] = [r["r_info_type"], r["r_addend"], label]
    return rows


def bitcode(path):
    ir = check_output([LLVM / "llvm-dis", path, "-o", "-"], text=True)
    marked = {}
    definitions = []
    for line in ir.splitlines():
        if line.startswith("@") and "9rpc_index" in line:
            name, *syms = SYMBOL.findall(line)
            m = DATA.search(name)
            if m:
                role = m.group(1)
                assert len(syms) == (1 if role == "GROUP" else 3)
                marked[role] = syms[:2]
        if line.startswith("define "):
            definitions.append(SYMBOL.search(line).group(1))
    roots = {sym for pair in marked.values() for sym in pair}
    ordered = [name for name in definitions if name in roots]
    assert set(ordered) == roots
    return marked, ordered


def extract(elf, name):
    section = ".text." + name
    sec = elf.get_section_by_name(section)
    body = sec.data()
    symbol = one(s for s in elf.get_section_by_name(".symtab").iter_symbols() if s.name == name)
    assert symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0
    assert symbol["st_size"] == len(body) and elf.get_section(symbol["st_shndx"]).name == section
    refs = relocations(elf, section)
    eh = elf.get_section_by_name(".eh_frame").data()
    edges = relocations(elf, ".eh_frame")
    at = one(i-8 for i, row in edges.items() if row == [2, 0, section])
    cie = at + 4 - word(eh, at+4)
    fde = frame(eh, at)
    assert edges[cie+19] == [2, 0, "DW.ref.rust_eh_personality"]
    assert word(fde, 12) == len(body) and fde[16] == 4
    ls = ".gcc_except_table." + name
    assert edges[at+17] == [2, 0, ls] and not elf.get_section_by_name(".rela" + ls)
    lsda = elf.get_section_by_name(ls).data()
    fields = [[i, t, a] for i, (t, a, _) in sorted(refs.items())]
    assert all(body[i:i+4] == bytes(4) for i, _, _ in fields)
    # Keep the actual CIE distance separately. No FDE bytes or nops discarded.
    shape = dict(body=body.hex(), fields=fields, cie=frame(eh, cie).hex(),
                 fde_head=fde[:4].hex(), fde_tail=fde[8:].hex(), lsda=lsda.hex())
    return [intern(SHAPES, shape), word(fde, 4), [intern(NAMES, refs[i][2]) for i, _, _ in fields]]


def case(path):
    src = (path / "typed.rs").read_bytes()
    assert src == generate(path.name).encode()
    linked = ELFFile((path / "linked").open("rb"))
    addends = {r["r_offset"]: r["r_addend"] for r in linked.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
    roots = {}
    syms = {}
    for sym in linked.get_section_by_name(".symtab").iter_symbols():
        m = DATA.search(sym.name)
        if m:
            role = m.group(1)
            assert sym["st_size"] == (8 if role == "GROUP" else 24)
            at = sym["st_value"]
            roots[role] = [addends[at+i] for i in range(0, sym["st_size"], 8)]
        if sym["st_info"]["type"] == "STT_FUNC":
            syms[sym.name] = sym["st_value"]
    obj = one(p for p in sorted(path.glob("linked.rpc_index.*.rcgu.o"))
              if any(x.name.startswith(".rela.data.rel.ro.") and DATA.search(x.name)
                     for x in ELFFile(p.open("rb")).iter_sections()))
    elf = ELFFile(obj.open("rb"))
    unit = int(re.search(r"-cgu\.(\d+)\.", obj.name).group(1))
    stages = {}
    for stage in ("no-opt", "thin-lto-after-import", "thin-lto-after-pm"):
        marked, ordered = bitcode(obj.with_suffix("."+stage+".bc"))
        assert set(marked) == set(roots)
        ranks = {role: [ordered.index(sym) for sym in names] for role, names in marked.items()}
        stages[stage] = dict(definitions=[intern(NAMES, x) for x in ordered], ranks=ranks)
    keep = set(ordered)
    assert len(keep) == len(ordered)
    # Independent labels, sourced from the fixture data roots. Cross-check all
    # four stages before following any constructor relocation.
    for role, names in marked.items():
        assert [syms[n] for n in names] == roots[role][:len(names)]
        data = one(s.name for s in elf.iter_sections() if s.name.startswith(".data.rel.ro.") and
                   DATA.search(s.name) and DATA.search(s.name).group(1) == role)
        refs = relocations(elf, data)
        for i, sym in enumerate(names):
            assert refs[8*i] == [1, 0, ".text."+sym]
    sections = [s.name[6:] for s in elf.iter_sections() if s.name.startswith(".text.") and s.name[6:] in keep]
    assert sections == ordered
    obj_records = [extract(elf, sym) for sym in ordered]
    assert ordered == sorted(ordered, key=syms.__getitem__)
    text = linked.get_section_by_name(".text")
    def get(at, n):
        off = at - text["sh_addr"]
        assert 0 <= off <= text["sh_size"]-n
        return text.data()[off:off+n]
    def destination(at):
        assert get(at-1, 1) in (b"\xe8", b"\xe9")
        return at + 4 + word(get(at, 4), 0)
    if "GROUP" in roots:
        at, = roots["GROUP"]
        n = ordered.index(marked["GROUP"][0])
        shape = json.loads(list(SHAPES)[obj_records[n][0]])
        assert len(bytes.fromhex(shape["body"])) == 326
        for off, role, kind in [(39, "TXS", 0), (60, "NUMBERS", 0), (267, "BLOCKS", 1),
                                (280, "NUMBERS", 1), (295, "TXS", 1), (308, "BLOCKS", 1)]:
            assert destination(at+off) == roots[role][kind]
            i = shape["fields"].index([off, 4, -4])
            assert json.loads(list(NAMES)[obj_records[n][2][i]]) == ".text." + marked[role][kind]
    # Save the linked cleanup destination for each exact-shape member. The
    # independent release and opener must agree at all three tree call sites.
    trees, writers = {}, {}
    for role, names in marked.items():
        if role == "GROUP":
            continue
        r, d, _ = roots[role]
        opened, dropped = [json.loads(list(SHAPES)[obj_records[ordered.index(n)][0]]) for n in names]
        if len(opened["body"]) == 2112 and len(dropped["body"]) == 306:
            t = destination(r+1038)
            assert t == destination(d+85) == destination(d+135)
            trees[role] = t
            w = destination(d+60)
            assert w == destination(d+112)
            writers[role] = w
            for index, field, final in ((0, 1038, t), (1, 85, t), (1, 135, t), (1, 60, w), (1, 112, w)):
                obj = obj_records[ordered.index(names[index])]
                site = json.loads(list(SHAPES)[obj[0]])["fields"].index([field, 4, -4])
                sym = json.loads(list(NAMES)[obj[2][site]]).removeprefix(".text.")
                assert syms[sym] == final
    return dict(source_sha256=sha256(src).hexdigest(), cgu=unit, ir=stages,
                sections=obj_records, linked_roots=roots, tree_destinations=trees, writer_destinations=writers)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    rows = {}
    for c in CASES:
        print("extract", c, flush=True)
        rows[c] = case(root / c)
    out = dict(names=[json.loads(k) for k in NAMES], shapes=[json.loads(k) for k in SHAPES], builds=rows)
    encoded = json.dumps(out, separators=(",", ":")) + "\n"
    (root / "builds.json").write_text(encoded)
    print("builds.json", sha256(encoded.encode()).hexdigest(), len(encoded), "bytes")
