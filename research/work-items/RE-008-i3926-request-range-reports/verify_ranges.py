"""Follow the request reports through every linked call and relocation operand."""
from collections import defaultdict, deque
import importlib.util
from pathlib import Path
import re
import struct

import range_paths

HERE = Path(__file__).resolve().parent
parent = HERE.parent / "RE-012-i3911-admission-address-reports/verify_reports.py"
spec = importlib.util.spec_from_file_location("clock_tables", parent)
clock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock)
q, r, p, elf, require = clock.q, clock.r, clock.p, clock.elf, clock.require

REQUEST, PRUNED, QUERY = 0x25EBDB0, 0x25EDBB0, 0x27860C0
NEXT, PHASE, JUMP = 0x238FE00, 0x2E21D40, 0x616148
COUNT, ROUND, COPY = 0x25FBA40, 0x2E06970, 0x64DF508
WORD, HASH, HEX = 0x25B8C60, 0x2599420, 0x26310E0
SOURCES = {"request": REQUEST, "cleared": PRUNED}
NEW = [REQUEST]
TIME, ESC, RES, DROP, FREE = 0x2506050, 0x25BF330, 0x231E050, 0x25F9BF0, r.FREE
TABLES = {0x6431CD8: clock.TIME[0x6431CD8]}
# Enum order, entry within the function, string displacement and literal.
PHASES = (
    (0x14, 0x36, 0x617314, b"CertifiedTwoChain"),
    (0xD1, 0xF3, 0x459520, b"CommitTx"),
    (0x74, 0x96, 0x617325, b"CommitBlock"),
    (0xA4, 0xC6, 0x617330, b"VoteTx"),
    (0x44, 0x66, 0x617336, b"VoteBlock"),
    (0xFE, 0x120, 0x61733F, b"Propose"),
)
q.DIRECT.update({REQUEST: "records3put", PRUNED: "records3put", NEXT: "btree..map..Iter",
                 COUNT: q.DIRECT[ROUND], PHASE: "diag..Reason$"})
q.LITERALS.update({a: s for _, _, a, s in PHASES})
q.LOCATIONS[0x6433598] = (b"src/lib.rs", 224, 1)
ordinary_role = q.role


def role(a):
    return (2, "phase offsets") if a == JUMP else ordinary_role(a)


q.role = role
HEAD = [0x64DF480, TIME]
LAST = [0x64DF498, FREE, r.RESUME]
PANIC = [0x5F2167, 0x6433B98, r.PANIC]
q.GOALS = {
    REQUEST: HEAD + [ESC, QUERY, FREE, FREE, DROP, FREE, NEXT, NEXT, PHASE, NEXT, PHASE,
                     RES, q.LINE] + [RES]*11 + [q.R2, RES] + LAST,
    PRUNED: HEAD + [FREE, FREE, ESC, COUNT, COPY, COUNT, COPY, QUERY, QUERY, RES, DROP, FREE,
                    q.LINE] + [RES]*13 + [q.R2] + LAST,
    QUERY: [0x5F72D0, WORD, 0x455420, HASH, 0x64E0B08, RES, RES],
    PHASE: [JUMP] + [a for _, _, a, _ in sorted(PHASES)] + [ESC] + [RES]*7,
    WORD: [ESC, ROUND, COPY] + PANIC + [RES]*5,
    HASH: [ESC, HEX] + PANIC + [RES]*4,
    COUNT: [0x5F1383]*3 + [0x6433598, 0x64DF848, 0x6433598, 0x64DF520],
    ROUND: [0x616EED]*3 + [0x6451AA0, 0x64DF848, 0x6451AA0, 0x64DF520],
    HEX: [q.HEX, ESC, 0x5F3CBB, ESC] + [RES]*3,
    **{a: q.GOALS[a] for a in (TIME, ESC, RES, DROP, 0x26A1370, *TABLES[0x6431CD8],
                                0x231DC90, q.LINE, q.E2, q.R2, q.GROW2)},
}


def phases(obj, index, section, objects, app, addr, pc):
    """Each signed entry addresses a code block relative to the table base."""
    src, table, start = q.resolve(obj, index, objects)
    relocs = src.relocations(table)
    require(src is obj and not start and src.section(table) == bytes(24) and
            set(relocs) == set(range(0, 24, 4)), "phase table extent")
    native = r.body(PHASE)
    local = p.read(app, ".rodata", addr, 24)
    for tag, (entry, field, target, text) in enumerate(PHASES):
        delta = 4*tag
        kind, label, add = relocs[delta]
        require((kind, obj.syms[label][2:4], add-delta) == (2, (section, 0), entry), "phase edge")
        require(struct.unpack_from("<i", local, delta)[0]+addr == pc+entry and
                struct.unpack("<i", r.read(JUMP+delta, 4))[0]+JUMP == PHASE+entry, "phase dispatch")
        require(native[field-3:field] == b"\x48\x8d\x35" and
                r.destination(native, PHASE, field) == target and
                native[field+4:field+9] == b"\xba"+struct.pack("<I", len(text)), "phase literal")
        print("phase", tag, hex(PHASE+entry), hex(target), text.decode())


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
    decisions = {m[1] for line in plan.read_text().splitlines()
                 if (m := re.search(r"inlined into '([^']+7records3put17h[^']+)'", line))}
    require(len(owners) == len(SOURCES) and owners <= decisions, "selected writers")
    return pending


def unequal_prune(source, fields, sites):
    """Compare control flow by instruction index, without credit or a byte mask."""
    native = r.body(PRUNED)
    left, right = r.decode(source), r.decode(native)
    require((len(source), len(native), len(left), len(right)) == (1565, 1558, 383, 379),
            "prune extents")
    extra = {96: "rax, rsi", 107: "rsi, qword ptr [r15]", 124: "rax, rsi",
             135: "rsi, qword ptr [r15]", 326: "rsi, r13", 334: "rsi, r13"}
    for i, operands in extra.items():
        require((left[i].mnemonic, left[i].op_str) == ("mov", operands), "count moves")
    for i in (109, 136):
        require((right[i].mnemonic, right[i].op_str) ==
                ("mov", "rsi, qword ptr [r15 + 0x10]"), "length reload")

    def index(seq, size):
        return {**{i.address: j for j, i in enumerate(seq)}, size: len(seq)}

    def build_index(j):
        return j + sum(j >= t for t in (96, 106, 123, 133, 324, 331)) - (j >= 109) - (j >= 136)

    x, y = index(left, len(source)), index(right, len(native))
    refs, changes, jumps = {}, [], []
    for f, endpoint in zip(fields, q.GOALS[PRUNED], strict=True):
        at = f["offset"]
        require(at not in refs and source[at:at+4] == bytes(4) and
                (f["width"], f["addend"], f["destination"]) == (4, -4, endpoint) and
                (f["kind"], f["role"]) == q.role(endpoint), "prune operand")
        refs[at] = None
    for j, original in enumerate(right):
        if j in (109, 136):
            continue
        compiled = left[build_index(j)]
        require(compiled.mnemonic == original.mnemonic, f"operation {j}")
        operand = compiled.address+compiled.size-4
        if operand in refs:
            require(compiled.bytes[:-4] == original.bytes[:-4], "external opcode")
            refs[operand] = original.address+original.size-4
        elif original.mnemonic.startswith("j"):
            dest = y[int(original.op_str, 16)]
            require(x[int(compiled.op_str, 16)] == build_index(dest), "branch edge")
            jumps.append([j, dest])
        elif j == 164:
            require(original.mnemonic == "nop" and (compiled.size, original.size) == (2, 9),
                    "loop alignment")
        elif j in (110, 137):
            require(original.op_str == "qword ptr [r15], rsi" and compiled.op_str == "rsi, r13",
                    "count capacity")
        elif compiled.bytes != original.bytes:
            # Copy source, width and original length move between registers.
            rename = {}
            if j in (92, 103, 119, 130):
                rename = {"rbp": "rbx"}
            elif j in (93, 99, 104, 120, 126, 131, 294, 309):
                rename = {"r13": "rbp"}
            elif j in (94, 121):
                rename = {"rax": "rsi"}
            elif j in (95, 96, 102, 106, 107, 122, 123, 129, 133, 134, 293, 296, 308, 311):
                rename = {"rbx": "r13", "r13": "rbp"}
            elif j in (113, 114, 115, 140, 141, 142, 145, 148, 149, 150, 205, 206, 209,
                       210, 211, 303, 318, 325, 332):
                rename = {"rsi": "r13"}
            elif j in (233, 236, 241, 242, 245, 249):
                rename = {"r12": "rbx"}
            renamed = re.sub(r"\b\w+\b", lambda m: rename.get(m[0], m[0]), original.op_str)
            require(renamed != original.op_str and renamed == compiled.op_str, f"register {j}")
            changes.append(j)
    require(set(range(len(left))) - {build_index(j) for j in range(len(right)) if j not in (109, 136)}
            == set(extra), "unaccounted instructions")
    require(len(changes) == 53 and len(jumps) == 52 and
            list(refs.values()) == q.offsets(PRUNED), "prune differences")

    def spans(seq, offsets, adjust):
        return [(adjust(offsets[pc]), adjust(offsets[pc+n]),
                 adjust(offsets[pad]) if pad else None, action) for pc, n, pad, action in seq]

    target_sites = q.stream.target().frame(PRUNED)["sites"]
    require(spans(sites, x, int) == spans(target_sites, y, build_index), "exception ranges")
    print("unequal prune", len(source), len(native), "branches", len(jumps),
          "references", len(refs), "exception sites", len(sites))
    return dict(start=PRUNED, source_length=len(source), target_length=len(native),
                source_sha256=r.sha(source), target_sha256=r.sha(native), fields=fields,
                registers=changes, branches=jumps, sites=sites)


def inspect(folder, plan):
    app = elf.Image((folder / "hl").read_bytes())
    files = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-", "hl.serde_core-"))]
    funcs, objects = q.object_row(files)
    symbols = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    for slot in q.IMPORTS:
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    pending = roots(funcs, app, plan)
    formatter, unequal = {}, None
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
            require((kind, add) == (rule, -4) and raw[off:off+4] == bytes(4), f"operand {a:#x} {off:#x} to {dest:#x}")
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
            elif dest == JUMP:
                require(a == PHASE, "phase table owner")
                phases(obj, i, sec, objects, app, actual, pc)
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

            else:
                q.check_data(obj, i, objects, dest, app, actual)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=dest))
        require(bytes(linked) == live, "local code")
        if a == PRUNED:
            first, second = obj.frame(sec, 0), app.frame(pc)
            delta = elf.differences(first, second)
            require(not delta or (delta == ["cfa"] and
                    elf.trimmed(first["cfa"]) == elf.trimmed(second["cfa"])), "prune link")
            require(first["range"] == len(raw) == second["range"], "prune object extent")
            unequal = raw, unequal_prune(raw, fields, second["sites"])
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
    require(unequal is not None, "prune control")
    require(set(links) == set(q.GOALS) - {PRUNED} and set(records) == set(NEW), "incomplete comparison")
    for a, sizes in sorted(outside.items()):
        print("outside", hex(a), sorted(sizes), "target", len(r.body(a)))
    require(len(formatter) == 1, "hex formatting path")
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
               paths=range_paths.callers(r, require),
               tables={hex(k): list(TABLES[k]) for k in sorted(tables)},
               external={hex(a): sorted(sizes) for a, sizes in sorted(outside.items())})
    doc["unequal"] = unequal[1]
    return bytes(buf), unequal[0], doc
