"""Follow the received block report through each linked call and relocation operand."""
from collections import defaultdict, deque
import importlib.util
from pathlib import Path
import re
import struct

import block_paths

HERE = Path(__file__).resolve().parent
parent = HERE.parent / "RE-012-i3911-admission-address-reports/verify_reports.py"
spec = importlib.util.spec_from_file_location("clock_tables", parent)
clock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock)
q, r, p, elf, require = clock.q, clock.r, clock.p, clock.elf, clock.require

GATHER, WRITER, RELEASE = 0x23800B0, 0x25EE1D0, 0x22F9D20
NEW = [GATHER]
TIME, ESC, RES, DROP, FREE = 0x2506050, 0x25BF330, 0x231E050, 0x25F9BF0, r.FREE
TABLES = {0x6431CD8: clock.TIME[0x6431CD8]}
VECTORS = {
    0x4553B0: ("entry pitch", 40, 40),
    0x4504B0: ("second pair delta", 80, 80),
    0x455AB0: ("group increment", 4, 4),
    0x451F30: ("initial indices", 0, 1),
}
q.LITERALS.update({addr: struct.pack("<QQ", lo, hi) for addr, (_, lo, hi) in VECTORS.items()})
q.DIRECT.update({WRITER: "7records3put", GATHER: "SpecFromIterNested",
                 RELEASE: "drop_in_place$LT$alloc..vec..Vec"})
ordinary_role = q.role


def role(dest):
    return (2, VECTORS[dest][0]) if dest in VECTORS else ordinary_role(dest)


q.role = role
q.GOALS = {
    GATHER: [0x64DF480]*2 + list(VECTORS) + [0x64DF498]*2 + [RELEASE, r.RESUME],
    RELEASE: [FREE, FREE],
    WRITER: [0x64DF480, TIME, FREE, ESC] + [q.HEX, ESC]*3 + [RES]*13 +
            [FREE, DROP, FREE, q.LINE] + [RES]*9 + [q.R2, 0x64DF498, FREE, r.RESUME],
    **{a: q.GOALS[a] for a in (TIME, ESC, RES, DROP, 0x26A1370, *TABLES[0x6431CD8],
                                0x231DC90, q.LINE, q.E2, q.R2, q.GROW2)},
}


def roots(funcs, app, plan):
    pending = deque()
    for key, row, opcode in (("gather", GATHER, 0xE9), ("received_at", WRITER, 0xE8)):
        name, = [n for n in funcs if f"4diag{len(key)}{key}17h" in n]
        (obj, sec), = funcs[name]
        pc = app.symbols[name]
        body = app.body(pc, obj.sh[sec][5])
        (off, target), = [(off, p.symbol(obj.symbol(i))) for off, (rel, i, add) in
                          obj.relocations(sec).items() if rel == 4 and add == -4 and
                          q.DIRECT[row] in obj.symbol(i)]
        linked = r.destination(body, pc, off)
        require(body[off-1] == opcode and linked == app.symbols[target], "linked caller")
        if row == GATHER:
            # Convert a slice length to its end pointer before the tail jump.
            require(off == 11 and body[:10] == bytes.fromhex("4869d2b00100004801f2"), "entry pitch")
        else:
            require(any(f"inlined into '{target}'" in line for line in plan.read_text().splitlines()),
                    "missing writer decision")
        (owner, index), = funcs[target]
        pending.append((row, target, linked, owner, index))
        print("caller", key, hex(off-1), hex(row))
    return pending


def unequal_writer(source, fields, sites):
    """Compare instruction indices and record all three changed branch targets."""
    native = r.body(WRITER)
    left, right = r.decode(source), r.decode(native)
    require((len(source), len(native), len(left), len(right)) == (2363, 2353, 537, 538),
            "writer extents")

    def index(seq, size):
        return {**{i.address: j for j, i in enumerate(seq)}, size: len(seq)}

    def build_index(j):
        return {91: 92, 92: 91, 94: 96, 95: 94, 96: 95}.get(j, j-(j >= 220))

    def op(i):
        return i.mnemonic + " " + i.op_str

    # The reference reads the writer before the first-element test, and
    # keeps the post-open length live across the empty outer-list branch.
    require(op(right[94]) == op(left[96]) == op(left[104]) == "mov r12, qword ptr [rsp]",
            "writer reload")
    require([op(i) for i in left[364:367]] == [
        "mov r15, qword ptr [rsp]", "mov rsi, qword ptr [r15 + 0x10]", "cmp qword ptr [r15], rsi"],
        "empty path")
    require(op(right[220]) == "mov r12, qword ptr [rsp + 0x80]" and op(right[221]) == "cmp rbx, r12"
            and op(left[220]) == "cmp rbx, qword ptr [rsp + 0x80]", "folded loop end")
    x, y = index(left, len(source)), index(right, len(native))
    refs, changes, jumps = {}, [], []
    for f, endpoint in zip(fields, q.GOALS[WRITER], strict=True):
        at = f["offset"]
        require(at not in refs and source[at:at+4] == bytes(4) and
                (f["width"], f["addend"], f["destination"]) == (4, -4, endpoint) and
                (f["kind"], f["role"]) == q.role(endpoint), "writer operand")
        refs[at] = None
    # Map each target instruction to its compiled counterpart. The writer
    # pointer is fetched on separate incoming edges in the local loop.
    redirected = {88: (367, 364), 96: (105, 104), 222: (94, 94)}
    for j, original in enumerate(right):
        if j in (220, 221):
            continue
        compiled = left[build_index(j)]
        require(compiled.mnemonic == original.mnemonic, f"operation {j}")
        operand = compiled.address+compiled.size-4
        if operand in refs:
            require(compiled.bytes[:-4] == original.bytes[:-4], "external opcode")
            refs[operand] = original.address+original.size-4
        elif original.mnemonic.startswith("j"):
            goal = y[int(original.op_str, 16)]
            local = x[int(compiled.op_str, 16)]
            if j in redirected:
                require((goal, local) == redirected[j], "reload edge")
            else:
                require(local == build_index(goal), "branch destination")
            jumps.append([j, goal, local])
        elif j in (93, 224):
            require(original.mnemonic == "nop" and
                    (original.size, compiled.size) == {93: (11, 9), 224: (15, 2)}[j], "loop padding")
        elif compiled.bytes != original.bytes:
            renamed = re.sub(r"\b(r12|r15)\b", lambda m: "r12" if m[0] == "r15" else "r15",
                             original.op_str)
            require(renamed != original.op_str and renamed == compiled.op_str, f"register {j}")
            changes.append(j)
    require(len(changes) == 64 and len(jumps) == 71 and
            list(refs.values()) == q.offsets(WRITER), f"writer differences {len(changes)} {len(jumps)}")

    def spans(seq, offsets, adjust):
        return [(adjust(offsets[pc]), adjust(offsets[pc+n]),
                 adjust(offsets[pad]) if pad else None, action) for pc, n, pad, action in seq]

    target_sites = q.stream.target().frame(WRITER)["sites"]
    require(spans(sites, x, int) == spans(target_sites, y, build_index), "exception ranges")
    print("unequal writer", len(source), len(native), "branches", len(jumps), "redirected", len(redirected),
          "references", len(refs), "exception sites", len(sites))
    return dict(start=WRITER, source_length=len(source), target_length=len(native),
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

            else:
                q.check_data(obj, i, objects, dest, app, actual)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=stem, destination=dest))
        require(bytes(linked) == live, "local code")
        if a == WRITER:
            first, second = obj.frame(sec, 0), app.frame(pc)
            delta = elf.differences(first, second)
            require(not delta or (delta == ["cfa"] and
                    elf.trimmed(first["cfa"]) == elf.trimmed(second["cfa"])), "writer link")
            require(first["range"] == len(raw) == second["range"], "writer object extent")
            unequal = raw, unequal_writer(raw, fields, second["sites"])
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
    require(unequal is not None, "writer control")
    require(set(links) == set(q.GOALS) - {WRITER} and set(records) == set(NEW), "incomplete comparison")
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
               paths=block_paths.callers(r, require),
               tables={hex(k): list(TABLES[k]) for k in sorted(tables)},
               external={hex(a): sorted(sizes) for a, sizes in sorted(outside.items())})
    doc["unequal"] = unequal[1]
    return bytes(buf), unequal[0], doc
