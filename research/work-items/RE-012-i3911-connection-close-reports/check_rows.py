"""Check each logical placement and the exact object and address reached in the test link."""
from collections import defaultdict, deque

from origins import CASES, base, q, r, p, elf, require, producers

WORD = 0x25FBA40
RPC = 0x5A80370
CLIENT = 0x4E3DB10
ROWS = [entry[2] for entry in CASES.values()]
NEW = ROWS + [CLIENT]
LOW = {"age", "verification", "check", "read", "terminal"}
FREE = r.FREE
q.DIRECT.update({WORD: q.DIRECT[q.DEC], RPC: "diag..GossipRpcRequest",
                 **{a: "records3put" for a in ROWS}})
q.LOCATIONS.update({0x6433598: (b"src/lib.rs", 224, 1),
                    0x64BAED0: (b"src/ser.rs", 747, 42),
                    0x64BAEE8: (b"src/ser.rs", 768, 42)})
q.LITERALS.update({0x93B89D: b"Peers", 0x93B87D: b"ClientBlocks", 0x93B889: b"start_round",
                   0x93B894: b"end_round", 0x93B8A2: b"GossipStatus", 0x93A10D: p.DATA[r.MSG]})


def clock(kind, row):
    liner = base.LOWER[q.LINER] if kind in LOW else q.LINER
    cleanup = [] if kind in ("age", "check") else [FREE, FREE]
    return [0x64E0990, 0x64E0F80, FREE, 0x64E0020, liner, row, 0x64E0F88,
            0x14C3950, 0x1533E80, q.E2] + cleanup + [r.RESUME]


def line(kind):
    ends = [0x64DF480, r.STAMP]
    finish = [FREE, r.DROP, FREE]
    if kind in ("check", "read", "request"):
        ends += [FREE, r.ESC, base.V4]
        if kind != "check":
            ends.append(r.ESC)
        ends += finish
        n = 7 if kind == "check" else 10
    elif kind == "terminal":
        ends += [r.ESC, base.IP, r.ESC, WORD, r.COPY, r.STAMP, FREE] + finish
        n = 13
    elif kind == "request_error":
        ends += [r.ESC, base.V4, RPC, FREE] + finish + [r.ESC]
        n = 11
    else:
        ends += [r.ESC, base.IP, FREE] + finish + [r.ESC]
        n = 10
    ends += [q.LINE] + [r.RES]*n + [q.R2, 0x64DF498, FREE, r.RESUME]
    return [base.LOWER.get(k, k) for k in ends] if kind in LOW else ends


COMMON = (base.V4, base.BYTE, r.ESC, r.RES, q.GROW, r.DROP, q.LINER, q.FILES)
q.GOALS = {
    **{a: clock(kind, row) for kind, (_, a, row, _) in CASES.items()},
    **{row: line(kind) for kind, (_, _, row, _) in CASES.items()},
    WORD: [0x5F1383]*3 + [0x6433598, 0x64DF848, 0x6433598, 0x64DF520],
    RPC: [0x93B89D, 0x93B87D, r.ESC, 0x93B889, q.ROUND, 0x93B894, q.ROUND, 0x93B8A2, r.ESC] +
         [r.RES]*8 + [0x93A10D, 0x64BAED0, r.PANIC, 0x93A10D, 0x64BAEE8, r.PANIC] + [r.RES]*2,
    **{a: q.GOALS[a] for a in COMMON + tuple(base.LOWER[k] for k in COMMON) +
                              (q.LINE, q.R2, q.GROW2, q.E2, q.BUF, q.E3)},
}


def roots(funcs, app):
    pending = deque()
    writers = {}
    for kind, (tag, clocked, row, site) in CASES.items():
        for suffix in ("", "_at"):
            key = tag + suffix
            n, = [s for s in funcs if f"4diag{len(key)}{key}17h" in s]
            (obj, sec), = funcs[n]
            pc = app.symbols[n]
            body = app.body(pc, obj.sh[sec][5])
            (off, target), = [(off, p.symbol(obj.symbol(i))) for off, (rel, i, add) in
                              obj.relocations(sec).items() if rel == 4 and add == -4 and
                              "records3put" in obj.symbol(i)]
            require(body[off-1] == 0xE8 and r.destination(body, pc, off) == app.symbols[target],
                    "linked caller")
            p.bind(writers, row, target)
            if not suffix:
                require(off == site+1, "clocked call position")
                pending.append((clocked, n, pc, obj, sec))
            print(kind, key, hex(off-1), hex(row))
    require(len(set(writers.values())) == 6, "six specializations")
    require(writers[0x25F4750] == writers[0x50DF590] and
            writers[0x25F7350] == writers[0x50E29A0], "paired specializations")
    return pending


def inspect(folder):
    app = elf.Image((folder / "hl").read_bytes())
    files = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-"))]
    funcs, objects = q.object_row(files)
    symbols = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    for slot in q.IMPORTS:
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    pending = roots(funcs, app)
    records, links, checked = {}, {}, {}
    outside = defaultdict(set)
    while pending:
        a, name, pc, obj, sec = pending.popleft()
        original = (obj, sec)
        require(original in funcs[name] and (name, pc) in symbols, "function definition")
        if (a, pc) in checked:
            require(checked[a, pc] == original, "inconsistent local definition")
            continue
        checked[a, pc] = original
        raw, native = obj.section(sec), r.body(a)
        require(len(raw) == len(native) == q.stream.target().frame(a)["range"], f"extent {a:#x}")
        live = app.body(pc, len(raw))
        frame = q.frame(obj, sec, app, pc, a)
        fields, local = [], {}
        for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()), q.GOALS[a], strict=True):
            rule, stem = q.role(dest)
            label = obj.symbol(i)
            require((kind, add) == (rule, -4) and raw[off:off+4] == bytes(4), "operand")
            actual = r.destination(live, pc, off)
            p.bind(local, dest, actual)
            if dest in q.IMPORTS:
                require(label == stem, "import name")
                p.import_at(app, actual, stem)
            elif dest in q.GOT:
                require(stem in label and r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == label,
                        f"GOT {dest:#x} {label}")
                if dest in (0x64E13D8, 0x64E13E0):
                    size = 256 if dest == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[label], size) ==
                            r.read(r.dyn[dest], size), "escape data")
            elif dest in q.DIRECT:
                key = p.symbol(label)
                require(stem in label and (key, actual) in symbols, f"symbol {dest:#x} {label}")
                if dest in q.GOALS:
                    owner = obj.syms[i][2]
                    if owner:
                        target = obj, owner
                    else:
                        target, = funcs[key]
                    pending.append((dest, key, actual, *target))
                else:
                    outside[dest].add(app.frame(actual)["range"])
            else:
                q.check_data(obj, i, objects, dest, app, actual)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=dest))
        require(q.place(raw, a, fields, (pc, local)) == live, "local placement")
        require(q.place(raw, a, fields) == native, "reference placement")
        counts = p.compare(raw, native, fields)
        require(counts["relocation_qualified"], "fixed byte")
        print(hex(a), len(raw), "raw", counts["raw_equal_bytes"], "fixed",
              counts["equal_non_relocation_bytes"], "fields", len(fields),
              "sites", len(frame["sites"]), r.sha(raw), r.sha(native))
        p.bind(links, a, r.sha(raw))
        if a in NEW:
            rec = dict(start=a, end=a+len(raw), source_body_sha256=r.sha(raw),
                       target_body_sha256=r.sha(native), relocations=fields, comparison=counts, **frame)
            p.bind(records, a, (raw, rec))
    require(set(links) == set(q.GOALS) and set(records) == set(NEW), "incomplete comparison")
    for a, sizes in sorted(outside.items()):
        print("outside", hex(a), sorted(sizes), "target", len(r.body(a)))
    # Store a compiler section once even when two distinct clocked
    # addresses require different link maps for it.
    offsets, buf, entries = {}, bytearray(), []
    for a in NEW:
        raw, rec = records[a]
        if raw not in offsets:
            offsets[raw] = len(buf)
            buf.extend(raw)
        entries.append(dict(**rec, source_offset=offsets[raw]))
    require(len(offsets) == 7, "distinct sections")
    print("functions", len(links), "link checks", len(checked),
          "placements", len(entries), "target bytes", sum(len(r.body(a)) for a in NEW),
          "object bytes", len(buf), "fields", sum(len(row["relocations"]) for row in entries),
          "ranges", sum(len(row["sites"]) for row in entries))
    return bytes(buf), dict(sha256=r.SHA, records=entries, sources=producers())
