"""Follow real Rust line-writer roots through their ELF links and target placements."""
from collections import defaultdict, deque
import struct

import placements

from roles import (
    CATCH, LIVE, REPLICA, SUCCESS, NEW, ROOTS, TABLE, FIELDS,
    DESCRIPTORS, SUCCESS_TABLE, elf, p, q, r, require, role,
)


def labels(raw, values, target):
    name, _, text, _, index = DESCRIPTORS[target]
    require(len(raw) == 40 and values == [name, text], "tag strings")
    words = struct.unpack("<5Q", raw)
    require(words == (0, len(name), 0, len(text), index), "variant name lengths and index")


def descriptor(obj, symbol, objects, app, pc, target):
    source, section, base = q.resolve(obj, symbol, objects)
    record = source.section(section)[base:base+40]
    linked = p.read(app, ".data.rel.ro", pc, 40)
    original = r.read(target, 40)
    edges = {off-base: item for off, item in source.relocations(section).items()
             if base <= off < base+40}
    require(sorted(edges) == [0, 16], "two string pointers")
    values, local, native = [], [], []
    name, name_at, text, text_at, tag = DESCRIPTORS[target]
    for off, expected, dest in ((0, name, name_at), (16, text, text_at)):
        kind, index, add = edges[off]
        require(kind == 1, "absolute object pointer")
        src, part, start = q.resolve(source, index, objects)
        position = start+add
        require(position >= 0 and position+len(expected) <= len(src.section(part)), "label bounds")
        values.append(src.section(part)[position:position+len(expected)])
        slot = app.slots[pc+off]
        address = app.symbols[slot] if slot in app.symbols else int(slot, 16)
        local.append(p.read(app, ".rodata", address, len(expected)))
        require(r.dyn[target+off] == dest, "tag string placement")
        native.append(r.read(dest, len(expected)))
    labels(record, values, target)
    labels(linked, local, target)
    labels(original, native, target)
    return [name.decode(), tag, text.decode()]


def table_offsets(values, address, base):
    require(len(values) == 60, "success table width")
    starts = [address+delta-base for delta in struct.unpack("<15i", values)]
    require(starts == [item[1] for item in SUCCESS_TABLE], "success switch edges")
    return starts


def table(obj, symbol, owner, objects, app, address, pc):
    source, section, base = q.resolve(obj, symbol, objects)
    entries = source.relocations(section)
    require(source is obj and base == 0 and source.section(section) == bytes(60), "offset array")
    require(set(entries) == set(range(0, 60, 4)), "15 table operands")
    linked = table_offsets(p.read(app, ".rodata", address, 60), address, pc)
    target = table_offsets(r.read(TABLE, 60), TABLE, SUCCESS)
    for i, entry in enumerate(linked):
        kind, index, add = entries[4*i]
        require((kind, obj.syms[index][2:4], add-4*i) == (2, (owner, 0), entry), "table edge")
    require(linked == target, "two switch tables")
    return linked


def roots(funcs, app):
    pending = deque()
    names = set()
    for marker, starts in (("quorum", (CATCH, LIVE)), ("replica", (REPLICA,))):
        key, = [k for k in funcs if f"4diag{len(marker)}{marker}17h" in k]
        (obj, sec), = funcs[key]
        raw = obj.section(sec)
        require(raw == bytes.fromhex("e900000000"), "typed tail jump")
        (off, (kind, index, add)), = obj.relocations(sec).items()
        writer = p.symbol(obj.symbol(index))
        require((off, kind, add) == (1, 4, -4) and "7records3put17h" in writer, "typed put")
        pc = app.symbols[key]
        linked = app.body(pc, len(raw))
        call = r.destination(linked, pc, off)
        require(linked[0] == 0xE9 and call == app.symbols[writer], "line call")
        (owner, part), = funcs[writer]
        for a in starts:
            pending.append((a, writer, call, owner, part))
        names.add(writer)
    require(len(names) == 2, "separate record types")
    return pending


def inspect(folder):
    app = elf.Image((folder / "hl").read_bytes())
    files = [p for p in sorted(folder.glob("hl.*.o"))
             if p.name.startswith(("hl.node.", "hl.base.", "hl.itoa-", "hl.std-", "hl.serde_core-"))]
    funcs, objects = q.object_row(files)
    definitions = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    pending = roots(funcs, app)
    choices = placements.choose(placements.typed_sections(pending, funcs))
    seen, full, output, descriptors = {}, {}, {}, {}
    outside = defaultdict(set)
    hex_paths = {}
    offsets = None
    while pending:
        a, key, pc, obj, sec = pending.popleft()
        require((obj, sec) in funcs[key] and (key, pc) in definitions, "complete symbol")
        if (a, pc) in seen:
            require(seen[a, pc] == (obj, sec), "local owner changed")
            continue
        seen[a, pc] = (obj, sec)
        raw, native = obj.section(sec), r.body(a)
        require(len(native) == q.stream.target().frame(a)["range"], f"extent {a:#x}")
        live = app.body(pc, len(raw))
        linked = bytearray(raw)
        fields = []
        for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()), FIELDS[a], strict=True):
            rule, stem = role(dest)
            require((kind, add) == (rule, -4) and raw[off:off+4] == bytes(4),
                    f"operand {a:#x}+{off:#x} to {dest:#x}")
            name = obj.symbol(i)
            actual = r.destination(live, pc, off)
            struct.pack_into("<i", linked, off, actual-pc-off-4)
            if dest in DESCRIPTORS:
                p.bind(descriptors, dest, descriptor(obj, i, objects, app, actual, dest))
            elif dest == TABLE:
                require(a == SUCCESS, "switch owner")
                offsets = table(obj, i, sec, objects, app, actual, pc)
            elif dest in q.IMPORTS:
                require(name == stem, "import name")
                p.import_at(q.stream.target(), dest, stem)
                p.import_at(app, actual, stem)
            elif dest in q.GOT:
                require(stem in name and r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == name,
                        f"GOT {dest:#x} {name}")
                if dest == q.HEX and name not in hex_paths:
                    hex_paths[name] = q.stream.check_hex(folder, app, name, app.symbols[name])
                if dest in (0x64E13D8, 0x64E13E0):
                    size = 256 if dest == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[name], size) == r.read(r.dyn[dest], size),
                            "escape table")
            elif dest in q.DIRECT:
                target = p.symbol(name)
                require(stem in target and (target, actual) in definitions, f"symbol {dest:#x} {name}")
                if dest in FIELDS:
                    section = obj.syms[i][2]
                    if section:
                        child = obj, section
                    else:
                        child, = funcs[target]
                    pending.append((dest, target, actual, *child))
                else:
                    outside[dest].add(app.frame(actual)["range"])
            else:
                q.check_data(obj, i, objects, dest, app, actual)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=dest))
        require(bytes(linked) == live, "linked code")
        frame = q.frame(obj, sec, app, pc, a)
        require(q.place(raw, a, fields) == native, f"target placement {a:#x}")
        stats = p.compare(raw, native, fields)
        require(stats["relocation_qualified"], f"fixed byte {a:#x}")
        p.bind(full, a, r.sha(raw))
        if a in NEW or a in ROOTS:
            row = dict(start=a, end=a+len(raw), source_body_sha256=r.sha(raw),
                       target_body_sha256=r.sha(native), comparison=stats, relocations=fields, **frame)
            p.bind(output, a, (raw, row))
    require(set(descriptors) == set(DESCRIPTORS) and offsets is not None, "all branches")
    require(set(output) == set(NEW) | set(ROOTS) and set(full) == set(FIELDS), "all functions")
    require(len(hex_paths) == 1, "hex helper identity")
    print("complete functions", len(full), "linked definitions", len(seen),
          "total", sum(len(r.body(k)) for k in full))
    return output, full, outside, descriptors, offsets, next(iter(hex_paths.values())), choices
