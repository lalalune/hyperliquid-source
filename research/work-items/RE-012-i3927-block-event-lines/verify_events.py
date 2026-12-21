"""Follow the actual section relocations from 24 rollover and 24 direct roots."""
from collections import defaultdict, deque
import struct

from families import FAMILIES, MODES, NEW, WRITERS
from roles import FIELDS, TABLES, elf, p, q, r, require, role


def targets(data, origin, pc, choices):
    length = len(choices)
    require(len(data) == 4*length, "switch length")
    actual = [origin+v-pc for v in struct.unpack(f"<{length}i", data)]
    require(actual == [x[0] for x in choices], "enum tags")
    return actual


def table(obj, index, owner, objects, app, actual, pc, a, dest):
    function, choices = TABLES[dest]
    require(a == function, "switch owner")
    count = len(choices)
    source, section, base = q.resolve(obj, index, objects)
    entries = source.relocations(section)
    require(source is obj and base == 0 and source.section(section) == bytes(4*count), "switch bytes")
    require(set(entries) == set(range(0, 4*count, 4)), "switch relocations")
    starts = targets(p.read(app, ".rodata", actual, 4*count), actual, pc, choices)
    native = targets(r.read(dest, 4*count), dest, a, choices)
    for i, start in enumerate(starts):
        kind, idx, add = entries[4*i]
        require((kind, obj.syms[idx][2:4], add-4*i) == (2, (owner, 0), start), "branch")
    require(starts == native, "same branch offsets")
    return starts


def pick(funcs, app, marker, a):
    key, = [s for s in funcs if marker in s]
    (obj, part), = funcs[key]
    return a, key, app.symbols[key], obj, part


def roots(funcs, app):
    todo = deque()
    for family in FAMILIES:
        for mode, put, writer in zip(MODES, family.puts, family.rolling, strict=True):
            tag = family.name+"_"+mode
            suffix = f"{len(tag)}{tag}17h"
            _, _, pc, obj, sec = pick(funcs, app, "4diag"+suffix, put)
            require(obj.section(sec) == bytes.fromhex("e900000000"), "typed tail call")
            (off, (kind, index, add)), = obj.relocations(sec).items()
            name = p.symbol(obj.symbol(index))
            require((off, kind, add) == (1, 4, -4) and "7records3put17h" in name, "put operand")
            raw = app.body(pc, 5)
            linked = r.destination(raw, pc, off)
            require(raw[0] == 0xE9 and linked == app.symbols[name], "linked put")
            (owner, part), = funcs[name]
            roll = pick(funcs, app, "4diag7rolling"+suffix, writer)
            _, _, address, clock, block = roll
            typ, child, delta = clock.relocations(block)[317]
            require((typ, delta) == (4, -4) and p.symbol(clock.symbol(child)) == name, "shared put")
            call = app.body(address, clock.sh[block][5])
            require(call[316] == 0xE8 and r.destination(call, address, 317) == linked, "rollover target")
            todo.extend(((put, name, linked, owner, part), roll))
    return todo


def inspect(folder):
    app = elf.Image((folder / "hl").read_bytes())
    files = [p for p in sorted(folder.glob("hl.*.o"))
             if p.name.startswith(("hl.node.", "hl.base.", "hl.itoa-", "hl.std-", "hl.serde_core-"))]
    funcs, objects = q.object_row(files)
    definitions = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    pending = roots(funcs, app)
    seen, full, output, tables = {}, {}, {}, {}
    outside = defaultdict(set)
    hex_paths = {}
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
            if dest in TABLES:
                p.bind(tables, dest, table(obj, i, sec, objects, app, actual, pc, a, dest))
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
                try:
                    q.check_data(obj, i, objects, dest, app, actual)
                except ValueError as exc:
                    raise ValueError(f"{exc} at {a:#x}+{off} for {dest:#x}") from exc
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=dest))
        require(bytes(linked) == live, "linked code")
        frame = q.frame(obj, sec, app, pc, a)
        require(q.place(raw, a, fields) == native, f"target placement {a:#x}")
        stats = p.compare(raw, native, fields)
        require(stats["relocation_qualified"], f"fixed byte {a:#x}")
        p.bind(full, a, r.sha(raw))
        if a in NEW or a in WRITERS or any(a in (*f.records, *f.entries) for f in FAMILIES):
            row = dict(start=a, end=a+len(raw), source_body_sha256=r.sha(raw),
                       target_body_sha256=r.sha(native), comparison=stats, relocations=fields, **frame)
            p.bind(output, a, (raw, row))
    require(set(tables) == set(TABLES) and len(hex_paths) == 1, "tables and hex")
    require(set(output) == set(NEW) | set(WRITERS) | {s for f in FAMILIES for s in (*f.records, *f.entries)} and set(full) == set(FIELDS), "complete graph")
    print("verified", len(full), "placements", len(seen), "linked definitions",
          sum(len(r.body(a)) for a in full), "bytes", sum(map(len,FIELDS.values())), "operands")
    return output, full, tables, next(iter(hex_paths.values())), outside
