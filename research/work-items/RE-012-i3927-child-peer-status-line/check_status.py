"""Bind the child-peer comparison and both iterator forms to the tested Rust program."""
from collections import deque, defaultdict
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ref = HERE.parent / "RE-012-i3911-paired-report-writers/verify_pairs.py"
spec = importlib.util.spec_from_file_location("peer_bindings", ref)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
q, r, p, elf, require = base.q, base.r, base.p, base.elf, base.require

TASK, CLOCK, ROW, SEQ = 0x5A61E40, 0x4E3F760, 0x50E7C90, 0x50457F0
STEP, VALUE, FLAG, COUNT = 0x5135900, 0x4FAC950, 0x5079CC0, 0x5077210
DEC, SAME, COMPARE = 0x50FC010, 0x4E06B40, 0x4E56DC0
MISS = 0x64DF830
NAV = b"library/alloc/src/collections/btree/navigate.rs"
q.DIRECT.update({ROW: "records3put", SEQ: "11collect_seq", STEP: "..btree..map..Iter",
                 VALUE: "diag..PeerConnectionStatus", FLAG: "15serialize_entry",
                 COUNT: "15serialize_entry", DEC: q.DIRECT[q.DEC], COMPARE: "4diag12same_entries"})
q.GOT[MISS] = (0x1680C10, "13unwrap_failed")
q.LITERALS.update({0x4596D8: b"verified", 0x451D50: b"connection_count"})
q.LOCATIONS.update({0x64A3718: (NAV, 534, 47), 0x64A2068: (NAV, 161, 36),
                    0x64A1A08: (b"src/lib.rs", 224, 1)})
q.GOALS = {
    CLOCK: base.clock(ROW),
    ROW: base.line(SEQ),
    SEQ: [STEP, base.IP, VALUE]*2 + [r.RES]*4 + [STEP] + [r.RES]*6,
    VALUE: [0x4596D8, FLAG, 0x451D50, COUNT, 0x64E0B08, r.RES, r.RES],
    FLAG: [r.ESC] + q.PANIC + [r.RES]*6,
    COUNT: [r.ESC, DEC, r.COPY] + q.PANIC + [r.RES]*5,
    DEC: [base.LUT]*3 + [0x64A1A08, 0x64DF848, 0x64A1A08, 0x64DF520],
    STEP: [0x64A3718, MISS, 0x64A2068, MISS],
    SAME: [COMPARE],
    COMPARE: [0x64A3718, MISS]*2 + [0x64A2068, MISS, 0x64A3718, MISS],
    **{a: q.GOALS[a] for a in (base.IP, base.V4, base.BYTE, r.ESC, q.LINE, r.RES, q.R2,
                                q.GROW, q.GROW2, r.DROP, q.E2, q.LINER, q.FILES, q.BUF, q.E3)},
}
NEW = [ROW, SEQ]


def roots(funcs, app):
    pending = deque()
    names = {}
    for tag in ("publish", "publish_at", "same"):
        name, = [n for n in funcs if f"4diag{len(tag)}{tag}17h" in n]
        (obj, sec), = funcs[name]
        pc = app.symbols[name]
        if tag == "same":
            pending.append((SAME, name, pc, obj, sec))
            continue
        body = app.body(pc, obj.sh[sec][5])
        (off, label), = [(off, p.symbol(obj.symbol(i))) for off, (rel, i, add) in
                         obj.relocations(sec).items() if rel == 4 and add == -4 and
                         "records3put" in obj.symbol(i)]
        require(body[off-1] == 0xE8 and r.destination(body, pc, off) == app.symbols[label],
                "linked caller")
        p.bind(names, ROW, label)
        if tag == "publish":
            require(off == 0x166, "clock call")
            pending.append((CLOCK, name, pc, obj, sec))
        print(tag, hex(off-1), "row", hex(ROW))
    return pending


def edges():
    """Read the report decision, label transfer and both pair paths."""
    for a, at, dest in ((TASK, 0x5A61F08, 0x4FAC310), (TASK, 0x5A61F23, SAME),
                        (TASK, 0x5A6200A, CLOCK), (SAME, SAME+0x189, COMPARE),
                        (CLOCK, CLOCK+0x165, ROW), (ROW, ROW+0x1F6, SEQ),
                        (SEQ, SEQ+0x172, STEP), (SEQ, SEQ+0x1A5, base.IP),
                        (SEQ, SEQ+0x1D8, VALUE), (SEQ, SEQ+0x263, STEP),
                        (SEQ, SEQ+0x2C0, base.IP), (SEQ, SEQ+0x2F7, VALUE),
                        (SEQ, SEQ+0x3A7, STEP), (VALUE, VALUE+0x4C, FLAG),
                        (VALUE, VALUE+0x71, COUNT), (COUNT, COUNT+0xB2, DEC)):
        op = {a+i.address: i for i in r.decode(r.body(a))}[at]
        require(op.bytes[0] in (0xE8, 0xE9) and r.destination(op.bytes, at, 1) == dest,
                f"edge at {at:#x}")
        print("edge", hex(at), op.bytes.hex(), hex(dest))
    lea = 0x5A61FE3
    load = r.read(lea, 7)
    addr = r.destination(load, lea, 3)
    require(load[:3] == bytes.fromhex("488d05") and addr == 0x93AB82 and
            r.read(addr, 18) == b"child_peers status", "label")
    for a, points in (
        (TASK, {0xEA: "je 0x188", 0x194: "lock cmpxchg byte ptr [rbp + 0x10], cl",
                0x1AA: "mov qword ptr [rsp + 8], rax", 0x1AF: "mov qword ptr [rsp + 0x10], 0x12",
                0x1B8: "mov qword ptr [rsp + 0x18], r13", 0x1C2: "lea rdx, [rsp + 8]",
                0x1D3: "lock cmpxchg byte ptr [r12], cl"}),
        (ROW, {0x114: "mov r15, qword ptr [r15 + 0x20]", 0x133: "mov rax, qword ptr [r15]",
               0x139: "neg rcx", 0x13C: "jno 0x162", 0x1F1: "lea rsi, [rsp + 0x28]",
               0x2FA: "mov byte ptr [r12 + rax], 0xa"}),
        (SEQ, {0x3C: "cmp qword ptr [rsp], 2", 0x9F: "cmp qword ptr [rsp], 2",
               0x113: "cmp qword ptr [rsp], 2", 0xE0: "lea rax, [rdi + 0x18]",
               0xE9: "lea r15, [rdi + 8]", 0x154: "lea rax, [rdi + 0x18]",
               0x15D: "lea r15, [rdi + 8]"}),
        (VALUE, {0x37: "lea rcx, [rbx + 8]", 0x47: "mov edx, 8", 0x69: "mov edx, 0x10"}),
        (FLAG, {0x87: "movzx ebp, byte ptr [rbx]", 0xAC: "test bpl, 1"}),
        (COUNT, {0x8A: "mov rdi, qword ptr [rbx]"}),
    ):
        ops = {i.address: f"{i.mnemonic} {i.op_str}" for i in r.decode(r.body(a))}
        require(points.items() <= ops.items(), f"inputs at {a:#x}")



def inspect(folder):
    app = elf.Image((folder / "hl").read_bytes())
    files = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-"))]
    funcs, objects = q.object_row(files)
    symbols = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    for slot in q.IMPORTS:
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    pending = roots(funcs, app)
    decision, = (folder.parent / "decision.log").read_text().splitlines()
    clock = next(rec for rec in pending if rec[0] == CLOCK)
    obj, sec = clock[-2:]
    writer, = [p.symbol(obj.symbol(i)) for _, i, _ in obj.relocations(sec).values()
               if "records3put" in obj.symbol(i)]
    require("12begin_tagged17" in decision and "inlined into '" + writer + "'" in decision,
            "label owner")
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
    offsets, buf, entries = {}, bytearray(), []
    for a in NEW:
        raw, rec = records[a]
        if raw not in offsets:
            offsets[raw] = len(buf)
            buf.extend(raw)
        entries.append(dict(**rec, source_offset=offsets[raw]))
    print("functions", len(links), "link checks", len(checked),
          "placements", len(entries), "target bytes", sum(len(r.body(a)) for a in NEW),
          "object bytes", len(buf), "fields", sum(len(row["relocations"]) for row in entries),
          "ranges", sum(len(row["sites"]) for row in entries))
    return bytes(buf), dict(sha256=r.SHA, records=entries)
