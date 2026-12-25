"""Trace references of one complete route symbol from one Rust archive and LLD link."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

PARENT = Path("research/work-items/RE-009-i3910-writer-reference")
sys.path.insert(0, str(PARENT.resolve()))
from blind import blind, projections, refs, require, verify, digest, spans
from resolve import FORWARD, witnesses

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NEW = (228, 369, 388)


def section(obj, sec, pos, n):
    b, masks = obj.body(sec, pos, n)
    rows = []
    for off, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        if not pos <= off < pos + n:
            continue
        name, _, part, *_ = obj.syms[idx]
        label = obj.text(name) if name else obj.section_name(part)
        rows.append([off-pos, kind, add, label])
    normalized = [(o-4, 16) if k == 19 else (o, 4) for o, k, *_ in rows]
    require(normalized == list(masks), "ELF relocations and TLS relaxation")
    require(all(b[o:o+4] == bytes(4) for o, *_ in rows), "ET_REL placeholders")
    return dict(body=b.hex(), fields=rows, section=obj.section_name(sec), sha256=digest(b))


def branch(engine, obj, idx, add):
    sub = engine.entry(obj, idx, add)
    if sub is None:
        name, owner, *_ = engine.symbol(obj, idx)
        require(owner is None and add == -4 and name, "unresolved callee")
        return dict(undefined=name)
    name, owner, sec, pos, n, _ = sub
    return dict(name=name, **section(owner, sec, pos, n))


def anchors(engine, obj, idx, add, tx, part, pos):
    name, table, sec, base, n, _ = engine.symbol(obj, idx)
    require(table is not None and add == -4 and base == 0, "data anchor")
    raw = table.section(sec)
    require(len(raw) == (20 if tx else 40), "anchor extent")
    data = dict(body=raw.hex(), fields=[])
    for off, (kind, index, a) in sorted(table.relocations(sec).items()):
        label, dest, sub, bias, size, _ = engine.symbol(table, index)
        if tx:
            require(kind == 2 and dest is obj and part == sub and bias == pos, "jump table points elsewhere")
            data["fields"].append([off, kind, a])
        else:
            require(kind == 1 and a == 0 and label and size > 0, "vtable reference")
            data["fields"].append([off, kind, a, label, section(dest, sub, bias, size)])
    return data


def archive(folder, node, library):
    paths = sorted((folder/"objects").glob("*.o"))
    require(paths and all(f.name.startswith("app.") and "no-opt" not in f.name for f in paths),
            "one Rust archive")
    blobs = [f.read_bytes() for f in paths]
    require(all(b[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", b, 16) == (1, 62)
                for b in blobs), "x86-64 ET_REL")
    build = refs.placer.Build(blobs, library)
    engine = refs.deep.Placer(node, build)
    row, = [(obj, sec, pos, n) for obj in build.objects for names, sec, pos, n in obj.functions()
            if "route" in names]
    owner, sec, start, n = row
    require(n == 406, "complete forwarder")
    out = section(*row)
    out["members"] = len(paths)
    out["route_object"] = digest(blobs[build.objects.index(owner)])
    out["targets"] = {}
    for off, (kind, idx, add) in sorted(owner.relocations(sec).items()):
        if not start <= off < start+n:
            continue
        offset = off-start
        require(kind in (4, 9) and add == -4, "forwarder operand")
        item = branch(engine, owner, idx, add)
        out["targets"][str(offset)] = item
        if offset not in NEW:
            continue
        _, obj, part, pos, length, _ = engine.entry(owner, idx, add)
        code = obj.section(part)
        item["children"] = {}
        for at, (how, index, delta) in sorted(obj.relocations(part).items()):
            if not pos <= at < pos+length:
                continue
            i = at-pos
            if how == 2:
                require((offset, i) in ((228, 7), (369, 51)), "unexpected data")
                item["anchor"] = anchors(engine, obj, index, delta, offset == 228, part, pos)
            else:
                require((how == 4 and code[at-1] in (0xe8, 0xe9)) or
                        (how == 9 and code[at-2:at] in (b"\xff\x15", b"\xff\x25")), "child opcode")
                item["children"][str(i)] = branch(engine, obj, index, delta)
    return out


def link(path, obj):
    """Resolve the actual linked call, including section-relative local duplicates."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN", "inspection link")
        text = elf.get_section_by_name(".text")
        base, code = text["sh_addr"], text.data()
        symbols = elf.get_section_by_name(".symtab")
        root, = symbols.get_symbol_by_name("route")
        a, n = root["st_value"], root["st_size"]
        require(n == 406 and root["st_info"]["type"] == "STT_FUNC", "linked forwarder")
        raw = code[a-base:a-base+n]
        rels = {r["r_offset"]-a: r for r in elf.get_section_by_name(".rela.text").iter_relocations()
                if a <= r["r_offset"] < a+n}
        require(sorted(rels) == [r[0] for r in obj["fields"]], "LLD relocation coverage")
        dyn = {}
        for name in (".rela.dyn", ".rela.plt"):
            table = elf.get_section_by_name(name)
            names = elf.get_section(table["sh_link"])
            for r in table.iter_relocations():
                kind = r["r_info_type"]
                dyn[r["r_offset"]] = (kind, r["r_addend"] if kind == 8 else names.get_symbol(r["r_info_sym"]).name)
        out = dict(sha256=digest(path.read_bytes()), start=hex(a), body=raw.hex(), links=[])
        for off, kind, add, label in obj["fields"]:
            rel = rels[off]
            symbol = symbols.get_symbol(rel["r_info_sym"])
            value = symbol["st_value"]
            addr = a + off + 4 + struct.unpack_from("<i", raw, off)[0]
            require(rel["r_info_type"] == kind, "changed field type")
            row = dict(offset=off, address=hex(addr), kind=kind, addend=rel["r_addend"],
                       symbol=symbol.name, symbol_base=hex(value))
            ref = obj["targets"][str(off)]
            if kind == 9:
                dyn_kind, dest = dyn[addr]
                require(dyn_kind == (6 if "undefined" in ref else 8), "GOT kind")
                row.update(dynamic=dyn_kind, slot=hex(addr))
            elif "undefined" in ref:
                plt = elf.get_section_by_name(".plt")
                pc = addr-plt["sh_addr"]
                stub = plt.data()[pc:pc+6]
                require(pc >= 0 and stub[:2] == b"\xff\x25", "PLT stub")
                slot = addr + 6 + struct.unpack_from("<i", stub, 2)[0]
                dyn_kind, dest = dyn[slot]
                require(dyn_kind == 7, "PLT kind")
                row.update(dynamic=dyn_kind, slot=hex(slot), stub=stub.hex())
            else:
                dest = addr
            if "undefined" in ref:
                require(dest == ref["undefined"] == symbol.name, "unresolved import")
                row["import"] = dest
            else:
                require(dest == value + rel["r_addend"] + 4, "LLD callee")
                candidates = symbols.get_symbol_by_name(ref["name"])
                matches = [s for s in candidates if s["st_info"]["type"] == "STT_FUNC"]
                which, = [s for s in matches if s["st_value"] == dest]
                size = which["st_size"]
                linked = code[dest-base:dest-base+size]
                fields = [(o, 4) for o, *_ in ref["fields"]]
                require(len(linked) == len(bytes.fromhex(ref["body"])) and
                        refs.uc.same_code(bytes.fromhex(ref["body"]), fields, linked), "LLD child body")
                row.update(final=hex(dest), body=linked.hex(), copies=sorted(hex(s["st_value"]) for s in matches))
            out["links"].append(row)
        return out
