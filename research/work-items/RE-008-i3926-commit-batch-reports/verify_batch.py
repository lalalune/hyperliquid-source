"""Follow the batch reports through every linked call and relocation operand."""
from collections import defaultdict, deque
import importlib.util
from pathlib import Path
import re
import struct

import commit_paths

HERE = Path(__file__).resolve().parent
parent = HERE.parent / "RE-012-i3911-admission-address-reports/verify_reports.py"
spec = importlib.util.spec_from_file_location("clock_tables", parent)
clock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock)
q, r, p, elf, require = clock.q, clock.r, clock.p, clock.elf, clock.require

PRUNE, COMMIT, SIZES, EXPIRE = 0x25F2170, 0x25F31E0, 0x25F3940, 0x25F0AE0
LIST, WEIGHT, RAW, NUMBER = 0x2609FE0, 0x2E21C20, 0x26310E0, 0x25A0120
SOURCES = {"prune": PRUNE, "commit": COMMIT, "sizes": SIZES, "expired": EXPIRE}
NEW = [PRUNE, SIZES, EXPIRE, LIST]
TIME, ESC, RES, DROP, FREE = 0x2506050, 0x25BF330, 0x231E050, 0x25F9BF0, r.FREE
TABLES = {0x6431CD8: clock.TIME[0x6431CD8]}
q.DIRECT.update({**{addr: "records3put" for addr in SOURCES.values()},
                 LIST: "10block_list", RAW: "10return_hex13serialize_raw",
                 WEIGHT: "diag..BlockBytesWeight", NUMBER: "15serialize_entry"})
q.LITERALS.update({0x617307: b"n_bytes", 0x61730E: b"weight",
                   0x5F2167: b"internal error: entered unreachable code"})
q.LOCATIONS.update({0x6433BE0: (b"src/ser.rs", 510, 42),
                    0x6433BF8: (b"src/ser.rs", 524, 42)})
HEAD = [0x64DF480, TIME]
LAST = [0x64DF498, FREE, r.RESUME]
AFTER_LIST = [FREE, FREE, DROP, FREE]
PANIC = [0x5F2167, 0x6433BE0, r.PANIC]
OPEN = HEAD + [FREE, FREE, ESC]
PAIR = [q.HEX, ESC, WEIGHT]
TIMED = [TIME, q.HEX, ESC]
LINE = [q.LINE, DROP, FREE]
q.GOALS = {
    PRUNE: HEAD + [ESC, LIST] + AFTER_LIST + [q.LINE] + [RES]*4 +
           [0x5F2167, 0x6433BF8, r.PANIC, RES, RES, q.R2] + LAST,
    COMMIT: HEAD + [ESC, ESC, LIST] + AFTER_LIST + [ESC, RAW, RAW, RES, q.LINE] +
            [RES]*7 + PANIC + [RES]*8 + [q.R2] + LAST,
    SIZES: OPEN + PAIR + LINE + PAIR + [RES]*19 + [q.R2, RES] + LAST,
    EXPIRE: OPEN + TIMED + LINE + TIMED + [RES]*16 + [q.R2] + [RES]*4 + LAST,
    LIST: [RAW, RAW, RES] + PANIC + [RES]*3,
    RAW: [q.HEX, ESC, 0x5F3CBB, ESC] + [RES]*3,
    WEIGHT: [0x617307, NUMBER, 0x61730E, NUMBER, 0x64E0B08, RES, RES],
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
    decisions = {m[1] for line in plan.read_text().splitlines()
                 if (m := re.search(r"inlined into '([^']+7records3put17h[^']+)'", line))}
    require(len(owners) == len(SOURCES) and owners <= decisions, "selected writers")
    return pending


def unequal_commit(source, fields, sites):
    """Compare control flow by instruction index, without credit or a byte mask."""
    native = r.body(COMMIT)
    left, right = r.decode(source), r.decode(native)
    require((len(source), len(native), len(left), len(right)) == (1875, 1876, 439, 437),
            "commit extents")
    require([(i.mnemonic, i.op_str) for i in left[50:52]] == [
        ("mov", "r12, qword ptr [rsp]"), ("mov", "rsi, qword ptr [r12 + 0x10]")],
        "two writer reloads")

    def index(seq, size):
        return {**{i.address: j for j, i in enumerate(seq)}, size: len(seq)}

    def build_index(j):
        return j if j < 50 else j+2

    x, y = index(left, len(source)), index(right, len(native))
    refs, changes, jumps = {}, [], []
    for f, endpoint in zip(fields, q.GOALS[COMMIT], strict=True):
        at = f["offset"]
        require(at not in refs and source[at:at+4] == bytes(4) and
                (f["width"], f["addend"], f["destination"]) == (4, -4, endpoint) and
                (f["kind"], f["role"]) == q.role(endpoint), "commit operand")
        refs[at] = None
    for j, original in enumerate(right):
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
        elif j == 210:
            require(original.mnemonic == "nop" and (compiled.size, original.size) == (2, 7),
                    "loop alignment")
        elif compiled.bytes != original.bytes:
            renamed = re.sub(r"\b(r12|rbp)\b",
                             lambda m: "rbx" if m[1] == "r12" else "r12", original.op_str)
            require(renamed != original.op_str and renamed == compiled.op_str, f"register {j}")
            changes.append(j)
    require(changes == [23, 25, 38, 39, 40, 42, 45, 47, 306, 308] and
            len(jumps) == 57 and list(refs.values()) == q.offsets(COMMIT), "commit differences")

    def spans(seq, offsets, adjust):
        return [(adjust(offsets[pc]), adjust(offsets[pc+n]),
                 adjust(offsets[pad]) if pad else None, action) for pc, n, pad, action in seq]

    target_sites = q.stream.target().frame(COMMIT)["sites"]
    require(spans(sites, x, int) == spans(target_sites, y, build_index), "exception ranges")
    print("unequal commit", len(source), len(native), "branches", len(jumps),
          "references", len(refs), "exception sites", len(sites))
    return dict(start=COMMIT, source_length=len(source), target_length=len(native),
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
        if a == COMMIT:
            first, second = obj.frame(sec, 0), app.frame(pc)
            delta = elf.differences(first, second)
            require(not delta or (delta == ["cfa"] and
                    elf.trimmed(first["cfa"]) == elf.trimmed(second["cfa"])), "commit link")
            require(first["range"] == len(raw) == second["range"], "commit object extent")
            unequal = raw, unequal_commit(raw, fields, second["sites"])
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
    require(unequal is not None, "commit control")
    require(set(links) == set(q.GOALS) - {COMMIT} and set(records) == set(NEW), "incomplete comparison")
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
               paths=commit_paths.callers(r, require),
               tables={hex(k): list(TABLES[k]) for k in sorted(tables)},
               external={hex(a): sorted(sizes) for a, sizes in sorted(outside.items())})
    doc['unequal'] = unequal[1]
    return bytes(buf), unequal[0], doc
