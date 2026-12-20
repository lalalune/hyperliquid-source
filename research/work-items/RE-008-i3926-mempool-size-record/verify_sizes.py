"""Verify the dual-layout collector and both size-report sorting paths."""
from collections import defaultdict, deque
import importlib.util
from pathlib import Path
import re
import struct

import size_paths

HERE = Path(__file__).resolve().parent
parent = HERE.parent / "RE-012-i3911-admission-address-reports/verify_reports.py"
spec = importlib.util.spec_from_file_location("clock_tables", parent)
clock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock)
q, r, p, elf, require = clock.q, clock.r, clock.p, clock.elf, clock.require

GATHER, WRITER, NEXT = 0x2346B80, 0x25F51F0, 0x238F540
SHORT, LONG, DRIFT = 0x26D4280, 0x4F440E0, 0x4F75E70
COUNT, COPY = 0x25FBA40, 0x64DF508
NEW = [GATHER]
TIME, ESC, RES, DROP, FREE = 0x2506050, 0x25BF330, 0x231E050, 0x25F9BF0, r.FREE
TABLES = {0x6431CD8: clock.TIME[0x6431CD8]}
q.DIRECT.update({WRITER: "7records3put", NEXT: "btree..map..Iter", COUNT: q.DIRECT[0x2E06970],
                 SHORT: "insertion_sort_shift_left", LONG: "14driftsort_main", DRIFT: "stable5drift4sort"})
q.GOT[0x64DF830] = (0x1680C10, "unwrap_failed")
q.LOCATIONS.update({0x642FBC0: (b"btree/navigate.rs", 534, 47),
                    0x642E318: (b"btree/navigate.rs", 161, 36),
                    0x6433598: (b"src/lib.rs", 224, 1)})
q.GOALS = {
    GATHER: [NEXT, 0x64DF498, 0x64DF480, NEXT, RES, 0x64DF498, FREE, r.RESUME],
    NEXT: [0x642FBC0, 0x64DF830, 0x642E318, 0x64DF830],
    SHORT: [],
    LONG: [0x64DF498, 0x64DF480, DRIFT, FREE, 0x64DF498, r.RESUME, FREE, r.RESUME],
    WRITER: [0x64DF480, TIME, FREE, FREE, ESC] + [ESC, COUNT, COPY]*6 +
            [q.HEX, ESC, TIME, q.LINE, DROP, FREE, q.HEX, ESC, TIME] +
            [RES]*63 + [q.R2, RES, 0x64DF498, FREE, r.RESUME],
    COUNT: [0x5F1383]*3 + [0x6433598, 0x64DF848, 0x6433598, 0x64DF520],
    **{a: q.GOALS[a] for a in (TIME, ESC, RES, DROP, 0x26A1370, *TABLES[0x6431CD8],
                                0x231DC90, q.LINE, q.E2, q.R2, q.GROW2)},
}


def roots(funcs, app, plan):
    pending = deque()
    for key, rows in (("gather", [GATHER]), ("order", [SHORT, LONG]), ("report_at", [WRITER])):
        name, = [n for n in funcs if f"4diag{len(key)}{key}17h" in n]
        (obj, sec), = funcs[name]
        pc = app.symbols[name]
        if key == "gather":
            pending.append((GATHER, name, pc, obj, sec))
            continue
        body = app.body(pc, obj.sh[sec][5])
        for row in rows:
            (off, target), = [(off, p.symbol(obj.symbol(i))) for off, (rel, i, add) in
                              obj.relocations(sec).items() if rel == 4 and add == -4 and
                              q.DIRECT[row] in obj.symbol(i)]
            linked = r.destination(body, pc, off)
            require(body[off-1] == 0xE8 and linked == app.symbols[target], "linked caller")
            if row == WRITER:
                require(any(f"inlined into '{target}'" in line for line in plan.read_text().splitlines()),
                        "missing writer decision")
            (owner, index), = funcs[target]
            pending.append((row, target, linked, owner, index))
            print("caller", key, hex(off-1), hex(row))
    return pending


# The differing writer is checked instruction by instruction, with no
# aligned comparison. The six decimal appends use the same instruction
# pattern. Indices below refer to the start of each complete FDE.
SKIP = {146+64*i for i in range(6)}
INSERT = ([p+64*i for i in range(6) for p in (134, 144)] + [479, 498, 498] +
          [p+50*i for i in range(6) for p in (848, 855, 862)])


def build_index(j):
    return j+sum(j >= p for p in INSERT)-sum(j >= p for p in SKIP)


def unequal_writer(source, fields, sites):
    native = r.body(WRITER)
    left, right = r.decode(source), r.decode(native)
    require((len(source), len(native), len(left), len(right)) == (5204, 5102, 1229, 1202),
            "writer extents")
    extra = {485: "rax, r14", 505: "rbx, qword ptr [rsp]", 506: "rsi, qword ptr [rbx + 0x10]"}
    for n in range(6):
        extra[134+65*n] = "rax, rsi"
        extra[145+65*n] = "rsi, qword ptr [r15]"
        for start in (857, 865, 873):
            extra[start+53*n] = "rsi, r12"
    require(set(range(len(left))) - {build_index(j) for j in range(len(right)) if j not in SKIP}
            == set(extra), "instruction map")
    for i, operands in extra.items():
        require((left[i].mnemonic, left[i].op_str) == ("mov", operands), f"extra move {i}")
    for i in SKIP:
        require((right[i].mnemonic, right[i].op_str) ==
                ("mov", "rsi, qword ptr [r15 + 0x10]"), "length reload")

    def index(seq, size):
        return {**{i.address: j for j, i in enumerate(seq)}, size: len(seq)}

    x, y = index(left, len(source)), index(right, len(native))
    refs, changes, jumps = {}, [], []
    for f, endpoint in zip(fields, q.GOALS[WRITER], strict=True):
        at = f["offset"]
        require(at not in refs and source[at:at+4] == bytes(4) and
                (f["width"], f["addend"], f["destination"]) == (4, -4, endpoint) and
                (f["kind"], f["role"]) == q.role(endpoint), "writer operand")
        refs[at] = None
    for j, original in enumerate(right):
        if j in SKIP:
            continue
        compiled = left[build_index(j)]
        require(compiled.mnemonic == original.mnemonic, f"operation {j}")
        off = compiled.address+compiled.size-4
        if off in refs:
            require(compiled.bytes[:-4] == original.bytes[:-4], "external opcode")
            refs[off] = original.address+original.size-4
        elif original.mnemonic.startswith("j"):
            dest = y[int(original.op_str, 16)]
            new = x[int(compiled.op_str, 16)]
            if j == 494:
                require((dest, new) == (567, 574) and left[new].op_str == "rbx, qword ptr [rsp]" and
                        left[new+1].op_str == "rsi, qword ptr [rbx + 0x10]", "empty list edge")
            else:
                require(new == build_index(dest), f"branch {j}")
            jumps.append([j, dest, new])
        elif j == 636:
            require(original.mnemonic == "nop" and (original.size, compiled.size) == (2, 4),
                    "loop padding")
        elif j-1 in SKIP:
            require(original.op_str == "qword ptr [r15], rsi" and compiled.op_str == "rsi, r12",
                    "capacity comparison")
        elif compiled.bytes != original.bytes:
            # Preserve operand order, offsets, immediates and widths. Accept
            # only the observed register transfers in the affected regions.
            if j == 480:
                renamed = original.op_str.replace("[rbp +", "[rax +")
            else:
                if j < 130:
                    alias = {"rbp": "r14"}
                elif j in (495, 513):
                    alias = {"r12": "r15"}
                elif 498 <= j <= 572 or j in (1118, 1120, 1146, 1148):
                    alias = {"r15": "rbx"}
                else:
                    alias = {"rbp": "r14", "r13": "rbp", "r12": "r13"}
                    if (130 <= j < 468 and (j-130) % 64 <= 15) or 820 <= j <= 1116:
                        alias["rbx"] = "r12"
                    if j >= 150 and not original.op_str.startswith("rsi, r"):
                        alias["rsi"] = "r12"
                    if 132 <= j <= 452 and (j-132) % 64 == 0:
                        alias["rax"] = "rsi"
                renamed = re.sub(r"\b\w+\b", lambda m: alias.get(m[0], m[0]), original.op_str)
            require(renamed == compiled.op_str and renamed != original.op_str, f"register {j}")
            changes.append(j)
    require(len(changes) == 240 and len(jumps) == 157 and list(refs.values()) == q.offsets(WRITER),
            "writer differences")

    def spans(seq, offsets, adjust):
        return [(adjust(offsets[pc]), adjust(offsets[pc+n]),
                 adjust(offsets[pad]) if pad else None, action) for pc, n, pad, action in seq]

    target_sites = q.stream.target().frame(WRITER)["sites"]
    require(spans(sites, x, int) == spans(target_sites, y, build_index), "exception ranges")
    print("unequal writer", len(source), len(native), "branches", len(jumps),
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
            require((kind, add) == (rule, -4) and raw[off:off+4] == bytes(4), f"operand {a:#x} {off:#x}")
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
               paths=size_paths.callers(r, require),
               tables={hex(k): list(TABLES[k]) for k in sorted(tables)},
               external={hex(a): sorted(sizes) for a, sizes in sorted(outside.items())})
    doc["unequal"] = unequal[1]
    return bytes(buf), unequal[0], doc
