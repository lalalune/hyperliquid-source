"""Bind the four mempool events and the registration outcome through the tested link."""
from collections import defaultdict, deque
import importlib.util
from pathlib import Path
import re
import struct

import error_arms
import events

HERE = Path(__file__).resolve().parent
parent = HERE.parent / "RE-012-i3911-admission-address-reports/verify_reports.py"
spec = importlib.util.spec_from_file_location("clock_tables", parent)
clock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock)
q, r, p, elf, require = clock.q, clock.r, clock.p, clock.elf, clock.require

LOCAL, REMOTE, EVICT, REG = 0x25F1340, 0x25F2B70, 0x25EF860, 0x25F69F0
RESULT, ERROR, RAW = 0x2E21840, 0x25FBB90, 0x26310E0
MISSING = 0x25F2530
SOURCES = {"local": LOCAL, "remote": REMOTE, "eviction": EVICT, "registration": REG,
           "unknown": MISSING}
NEW = [LOCAL, REMOTE, EVICT, REG, RESULT]
TIME, ESC, RES, DROP, FREE = 0x2506050, 0x25BF330, 0x231E050, 0x25F9BF0, r.FREE
TABLES = {0x6431CD8: clock.TIME[0x6431CD8]}
q.DIRECT.update({**{addr: "records3put" for addr in SOURCES.values()},
                 RESULT: "diag..Registration", ERROR: "diag..ConsensusError"})
q.LITERALS.update({0x6172F5: b"NotNew", 0x6172EB: b"Registered", 0x6172FB: b"Equivocation"})
HEAD = [0x64DF480, TIME]
END = [FREE, DROP, FREE, q.LINE]
LAST = [q.R2, 0x64DF498, FREE, r.RESUME]
TRANSACTION = HEAD + [FREE, ESC, q.HEX, ESC, q.HEX, ESC, ESC] + END + [RES]*15 + LAST
q.GOALS = {
    MISSING: HEAD + [FREE, ESC, q.HEX, ESC] + END + [q.HEX, ESC] + [RES]*14 + LAST,
    LOCAL: TRANSACTION, REMOTE: TRANSACTION,
    EVICT: HEAD + [FREE, ESC, q.HEX, ESC, ESC] + END + [RES]*12 + LAST,
    REG: HEAD + [ESC, q.HEX, ESC, RESULT, FREE] + END + [RES]*10 + LAST,
    RESULT: [0x6172F5, 0x6172EB, ESC, RAW, 0x6172FB, ESC, ERROR] + [RES]*12,
    RAW: [q.HEX, ESC, 0x5F3CBB, ESC] + [RES]*3,
    **{a: q.GOALS[a] for a in (TIME, ESC, RES, DROP, 0x26A1370, *TABLES[0x6431CD8],
                                0x231DC90, q.LINE, q.E2, q.R2, q.GROW2)},
}


def roots(funcs, app, plan):
    pending = deque()
    owners = set()
    for tag, row in SOURCES.items():
        key = tag + "_at"
        name, = [n for n in funcs if f"4diag{len(key)}{key}17h" in n]
        (obj, sec), = funcs[name]
        pc = app.symbols[name]
        body = app.body(pc, obj.sh[sec][5])
        (off, writer), = [(off, p.symbol(obj.symbol(i))) for off, (rel, i, add) in
                           obj.relocations(sec).items() if rel == 4 and add == -4 and
                           "records3put" in obj.symbol(i)]
        linked = r.destination(body, pc, off)
        require(body[off-1] == 0xE8 and linked == app.symbols[writer], "linked caller")
        (owner, index), = funcs[writer]
        pending.append((row, writer, linked, owner, index))
        owners.add(writer)
        print("caller", key, hex(off-1), hex(row))
    found = []
    for line in plan.read_text().splitlines():
        pair = re.search(r"'[^']+12begin_tagged17h[^']+' inlined into '([^']+7records3put17h[^']+)'", line)
        require(pair is not None, "label call")
        found.append(pair[1])
    require(len(found) == len(owners) == 5 and owners == set(found), "separate compiled rows")
    return pending


def list_control(raw, fields, sites):
    """Compare instruction order without qualifying the unequal sections."""
    target = r.body(MISSING)
    left, right = r.decode(raw), r.decode(target)
    require((len(raw), len(target), len(left), len(right)) == (1636, 1598, 379, 379),
            "list extents")
    xindex = {ins.address: i for i, ins in enumerate(left)}
    yindex = {ins.address: i for i, ins in enumerate(right)}
    xindex[len(raw)] = yindex[len(target)] = len(left)
    placed, changes, jumps, pads = {}, [], [], []
    for f, endpoint in zip(fields, q.GOALS[MISSING], strict=True):
        at = f["offset"]
        require(at not in placed and raw[at:at+4] == bytes(4) and
                (f["width"], f["addend"], f["destination"]) == (4, -4, endpoint) and
                (f["kind"], f["role"]) == q.role(endpoint), "list operand")
        placed[at] = None
    for j, (x, y) in enumerate(zip(left, right, strict=True)):
        require(x.mnemonic == y.mnemonic, "list operation")
        off = x.address+x.size-4
        if off in placed:
            require(x.bytes[:-4] == y.bytes[:-4], "list external opcode")
            placed[off] = y.address+y.size-4
        elif x.mnemonic.startswith("j"):
            lhs, rhs = xindex[int(x.op_str, 16)], yindex[int(y.op_str, 16)]
            if lhs != rhs:
                require((j, x.mnemonic, lhs, rhs) == (87, "je", 123, 125), "list branch target")
                for seq in (left, right):
                    require([op.mnemonic + " " + op.op_str for op in seq[123:125]] ==
                            ["mov r15, qword ptr [rsp]", "mov rsi, qword ptr [r15 + 0x10]"],
                            "empty-list reloads")
            jumps.append([j, lhs, rhs])
        elif x.mnemonic == "nop":
            pads.append([j, x.size, y.size])
        elif x.bytes != y.bytes:
            swapped = re.sub(r"\br(12|15)([bdw]?)\b",
                             lambda m: ("r15" if m[1] == "12" else "r12") + m[2], x.op_str)
            require(swapped != x.op_str and swapped == y.op_str, "list operands")
            changes.append(j)
    require(list(placed.values()) == q.offsets(MISSING) and len(changes) == 59 and
            pads == [[203, 13, 3]] and [row for row in jumps if row[1] != row[2]] == [[87, 123, 125]],
            "list sites")

    def ranges(data, index):
        return [(index[at], index[at+n], index[pad] if pad else None, action)
                for at, n, pad, action in data]

    ref_sites = q.stream.target().frame(MISSING)["sites"]
    require(ranges(sites, xindex) == ranges(ref_sites, yindex), "list exceptions")
    print("unequal list", len(raw), len(target), "instructions", len(left), "swaps", len(changes),
          "operands", len(fields), "ranges", len(sites))
    return dict(start=MISSING, end=MISSING+len(target), object_sha256=r.sha(raw),
                target_sha256=r.sha(target), source_length=len(raw), fields=fields, sites=sites,
                registers=changes, nops=pads, branches=jumps)


def inspect(folder, plan):
    app = elf.Image((folder / "hl").read_bytes())
    files = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-", "hl.serde_core-"))]
    funcs, objects = q.object_row(files)
    symbols = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    for slot in q.IMPORTS:
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    pending = roots(funcs, app, plan)
    formatter = {}
    error_map = None
    unequal = None
    gaps = {}
    records, links, checked = {}, {}, {}
    tables = set()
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
        require(len(native) == q.stream.target().frame(a)["range"], f"extent {a:#x}")
        live = app.body(pc, len(raw))
        linked = bytearray(raw)
        fields, local = [], {}
        for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()), q.GOALS[a], strict=True):
            rule, stem = q.role(dest)
            label = obj.symbol(i)
            require((kind, add) == (rule, -4) and raw[off:off+4] == bytes(4), "operand")
            actual = r.destination(live, pc, off)
            p.bind(local, dest, actual)
            struct.pack_into("<i", linked, off, actual-pc-off-4)
            if dest in q.IMPORTS:
                require(label == stem, "import name")
                p.import_at(app, actual, stem)
            elif dest in q.GOT:
                require(stem in label and r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == label,
                        f"GOT {dest:#x} {label}")
                if dest == q.HEX and label not in formatter:
                    formatter[label] = q.stream.check_hex(folder, app, label, app.symbols[label])
                if dest in (0x64E13D8, 0x64E13E0):
                    size = 256 if dest == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[label], size) ==
                            r.read(r.dyn[dest], size), "escape data")
            elif dest in TABLES:
                clock.table(obj, i, objects, dest, app, actual, pending, funcs, tables)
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
                    if dest == ERROR:
                        (owner, idx), = funcs[key]
                        error_map = error_arms.inspect(q, ERROR, owner, idx, objects, app, actual)
                        p.bind(gaps, ERROR, owner.section(idx))
            else:
                q.check_data(obj, i, objects, dest, app, actual)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=dest))
        require(bytes(linked) == live, "local code")
        if a == MISSING:
            first, second = obj.frame(sec, 0), app.frame(pc)
            diff = elf.differences(first, second)
            require(not diff or (diff == ["cfa"] and
                    elf.trimmed(first["cfa"]) == elf.trimmed(second["cfa"])), "list link")
            require(first["range"] == len(raw) == second["range"], "list object extent")
            unequal = list_control(raw, fields, second["sites"])
            p.bind(gaps, MISSING, raw)
            continue
        frame = q.frame(obj, sec, app, pc, a)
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
    require(tables == set(TABLES), "missing vtable")
    require(set(links) == set(q.GOALS) - {MISSING} and set(records) == set(NEW), "incomplete comparison")
    for a, sizes in sorted(outside.items()):
        print("outside", hex(a), sorted(sizes), "target", len(r.body(a)))
    require(unequal and error_map and set(gaps) == {MISSING, ERROR}, "missing comparisons")
    require(len(formatter) == 1 and len(outside[ERROR]) == 1, "formatter and error paths")
    offsets, buf, entries = {}, bytearray(), []
    for a in NEW:
        raw, rec = records[a]
        if raw not in offsets:
            offsets[raw] = len(buf)
            buf.extend(raw)
        entries.append(dict(**rec, source_offset=offsets[raw]))
    require(len(offsets) == len(NEW), "distinct sections")
    print("functions", len(links), "link checks", len(checked),
          "placements", len(entries), "target bytes", sum(len(r.body(a)) for a in NEW),
          "object bytes", len(buf), "fields", sum(len(row["relocations"]) for row in entries),
          "ranges", sum(len(row["sites"]) for row in entries))
    doc = dict(sha256=r.SHA, records=entries, hex_object_sha256=next(iter(formatter.values())),
               tables={hex(k): list(TABLES[k]) for k in sorted(tables)},
               producers=events.callers(r, require), error_map=error_map, unequal=unequal)
    return bytes(buf), gaps[MISSING] + gaps[ERROR], doc
