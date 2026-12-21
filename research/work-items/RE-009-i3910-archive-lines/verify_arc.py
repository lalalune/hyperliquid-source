"""Traverse both actual links and check the target layout under separate alias choices."""
from collections import defaultdict, deque
import struct
from roles import FIELDS, ROUTES, WINDOWS, NAMES, SSSE3, elf, p, q, r, require

role = q.role


def pick(funcs, app, marker, a):
    key, = [s for s in funcs if marker in s]
    (obj, part), = funcs[key]
    return a, key, app.symbols[key], obj, part


def roots(funcs, app):
    pending = deque()
    for name, _, _, roll, address in ROUTES:
        clock = "write_"+name
        wrapper = pick(funcs, app, f"4diag{len(clock)}{clock}17h", roll)
        direct = pick(funcs, app, f"4diag{len(name)}{name}17h", address)
        for (_,key,pc,obj,sec), off, opcode in ((wrapper,317,0xE8),(direct,1,0xE9)):
            data = obj.section(sec)
            kind, i, delta = obj.relocations(sec)[off]
            symbol = p.symbol(obj.symbol(i))
            require("7records3put17h" in symbol and (kind, delta, data[off-1]) == (4,-4,opcode),
                    "typed put reference")
            live = app.body(pc,len(data))
            target = r.destination(live,pc,off)
            require(live[off-1] == opcode and target == app.symbols[symbol], "linked writer")
            if opcode == 0xE8:
                pending.append(wrapper)
                shared = symbol, target
            else:
                require(len(data) == 5 and (symbol,target) == shared,"same definition")
                (owner, part), = funcs[symbol]
                pending.append((address,symbol,target,owner,part))
    return pending


def inspect(folder):
    app = elf.Image((folder / "hl").read_bytes())
    files = [p for p in sorted(folder.glob("hl.*.o"))
             if p.name.startswith(("hl.node.", "hl.payload.", "hl.base.", "hl.itoa-", "hl.std-", "hl.serde_core-"))]
    funcs, objects = q.object_row(files)
    definitions = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    pending = roots(funcs, app)
    seen, full, output = {}, {}, {}
    outside = defaultdict(set)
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
            if dest in q.IMPORTS:
                require(name == stem, "import name")
                p.import_at(q.stream.target(), dest, stem)
                p.import_at(app, actual, stem)
            elif dest in q.GOT:
                require(stem in name and r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == name,
                        f"GOT {dest:#x} {name}")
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
        if a in WINDOWS or a in NAMES or a in (SSSE3, q.BUF):
            row = dict(start=a, end=a+len(raw), source_body_sha256=r.sha(raw),
                       target_body_sha256=r.sha(native), comparison=stats, relocations=fields, **frame)
            p.bind(output, a, (raw, row))
    require(set(full) == set(FIELDS) and set(output) == WINDOWS | set(NAMES) | {SSSE3, q.BUF},
            "all typed archive paths")
    print("verified",len(full),"full placements",sum(len(r.body(a)) for a in full),"bytes",
          sum(map(len,FIELDS.values())),"operands")
    return output,full,{a:sorted(v) for a,v in sorted(outside.items())}
