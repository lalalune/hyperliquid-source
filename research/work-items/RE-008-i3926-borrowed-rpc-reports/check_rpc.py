"""Check borrowed records from original caller through both rebuilt links."""
from collections import defaultdict, deque
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ref = HERE.parent / "RE-012-i3911-paired-report-writers/verify_pairs.py"
spec = importlib.util.spec_from_file_location("borrowed_bindings", ref)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
q, r, p, elf, require = base.q, base.r, base.p, base.elf, base.require

REPLY, DROP, TIMEOUT = 0x50E8120, 0x50DFEF0, 0x50E62E0
RESULT, ERR, OK = 0x59F6CE0, 0x5A72EB0, 0x4FAEA70
COUNT, HASH = 0x5077210, 0x5090AA0
REQUESTER, SERVER = 0x5A79730, 0x5A77350
# Method, caller, label load, source literal, call, clock, writer
PATHS = (
    ("response", REQUESTER, 0x5A7A70D, 0x93B6DD, b"Rpc requester response", 0x5A7A772, 0x4E3E230, REPLY),
    ("disconnect", SERVER, 0x5A77CC8, 0x93B621, b"Dropping tcp stream", 0x5A77D13, 0x4E3E890, DROP),
    ("expiry", SERVER, 0x5A7831A, 0x93B663, b"Rpc connection timed out", 0x5A78368, 0x4E3F110, TIMEOUT),
)
NEW = (REPLY, DROP)
q.DIRECT.update({a: "records3put" for *_, a in PATHS})
q.DIRECT.update({RESULT: "result..Result", OK: "diag..Status", ERR: "diag..ConsensusError",
                 COUNT: "15serialize_entry", HASH: "15serialize_entry", r.DEC: q.DIRECT[q.DEC]})
q.LITERALS.update({0x93A177: b"Ok", 0x93A179: b"Err", 0x91996F: b"n", 0x919970: b"last_block_hash"})
q.LOCATIONS[0x64A1A08] = (b"src/lib.rs", 224, 1)
END = [q.R2, 0x64DF498, r.FREE, r.RESUME]
q.GOALS = {
    **{clock: base.clock(row) for *_, clock, row in PATHS},
    REPLY: [0x64DF480, r.STAMP, r.ESC, q.QUERY, RESULT, r.FREE, r.FREE,
            r.DROP, r.FREE, q.LINE] + 8*[r.RES] + END,
    DROP: [0x64DF480, r.STAMP, r.FREE, r.ESC, q.HEX, r.ESC, r.ESC,
           r.FREE, r.DROP, r.FREE, q.LINE] + 12*[r.RES] + END,
    RESULT: [0x93A179, r.ESC, ERR, 0x93A177, r.ESC, OK] + 9*[r.RES],
    OK: [0x91996F, COUNT, 0x919970, HASH, 0x64E0B08, r.RES, r.RES],
    COUNT: [r.ESC, r.DEC, r.COPY] + q.PANIC + [r.RES]*5,
    HASH: [r.ESC, q.RAW] + q.PANIC + [r.RES]*5,
    r.DEC: [base.LUT]*3 + [0x64A1A08, 0x64DF848, 0x64A1A08, 0x64DF520],
    **{a: q.GOALS[a] for a in (q.QUERY, q.ROUND, q.HASH, q.RAW, q.DEC,
                                r.ESC, q.LINE, r.RES, q.R2, q.GROW, q.GROW2, r.DROP,
                                q.E2, q.LINER, q.FILES, q.BUF, q.E3)},
}


def edge(a, site, dest):
    ins = {a+i.address: i for i in r.decode(r.body(a))}
    op = bytes(ins[site].bytes)
    require(op[0] == 0xE8 and len(op) == 5 and r.destination(op, site, 1) == dest,
            f"direct call {site:#x}")
    print("edge", hex(a), hex(site), op.hex(), hex(dest))


def expect(a, points):
    instructions = {a+i.address: f"{i.mnemonic} {i.op_str}" for i in r.decode(r.body(a))}
    require(points.items() <= instructions.items(), f"field transfer {a:#x}")


def origins():
    for name, caller, site, literal, text, op, clock, row in PATHS:
        lea = r.read(site, 7)
        require(r.destination(lea, site, 3) == literal and r.read(literal, len(text)) == text,
                f"label {name}")
        expected = "488d15" if row == REPLY else "488d05"
        require(lea[:3] == bytes.fromhex(expected), "label register")
        edge(caller, op, clock)
        edge(clock, clock+0x15C, row)
        print(name, hex(site), hex(literal), text)
    expect(REQUESTER, {0x5A7A714: "mov qword ptr [rsp + 0x80], rdx",
                       0x5A7A71C: "mov qword ptr [rsp + 0x88], 0x16",
                       0x5A7A728: "mov qword ptr [rsp + 0x90], r12",
                       0x5A7A730: "mov qword ptr [rsp + 0x98], rax",
                       0x5A7A738: "mov byte ptr [rsp + 0xa0], cl",
                       0x5A7A74F: "movups xmmword ptr [rsp + 0xa1], xmm0",
                       0x5A7A757: "movups xmmword ptr [rsp + 0xb1], xmm1",
                       0x5A7A767: "lea rdx, [rsp + 0x80]"})
    expect(SERVER, {0x5A77CCF: "mov qword ptr [rsp + 0x170], rax",
                    0x5A77CD7: "mov qword ptr [rsp + 0x178], 0x13",
                    0x5A77CF3: "movups xmmword ptr [rsp + 0x180], xmm0",
                    0x5A77CFB: "movups xmmword ptr [rsp + 0x190], xmm1",
                    0x5A77D08: "lea rdx, [rsp + 0x170]",
                    0x5A78321: "mov qword ptr [rsp + 0x190], rax",
                    0x5A78329: "mov qword ptr [rsp + 0x198], 0x18",
                    0x5A78345: "movaps xmmword ptr [rsp + 0x170], xmm0",
                    0x5A7834D: "movaps xmmword ptr [rsp + 0x180], xmm1",
                    0x5A7835D: "lea rdx, [rsp + 0x170]"})
    expect(REPLY, {REPLY+0x76: "mov r15, qword ptr [r15 + 0x10]",
                   REPLY+0x112: "mov r13, qword ptr [r15 + 0x10]",
                   REPLY+0x168: "add r15, 0x18"})
    expect(RESULT, {RESULT+8: "cmp byte ptr [rdi + 8], 2", RESULT+0xC: "jne 0xbc",
                    RESULT+0x12: "mov r14, qword ptr [rdi]"})
    expect(HASH, {HASH+0xA9: "cmp byte ptr [rbx], 0"})
    expect(DROP, {DROP+0x92: "mov rbp, qword ptr [r12 + 0x10]",
                  DROP+0x139: "lea rdx, [rbp + 0x10]", DROP+0x160: "mov esi, 0x42",
                  DROP+0x165: "mov ecx, 0x20", DROP+0x1C3: "mov r12, qword ptr [rbp + 0x38]",
                  DROP+0x1C7: "mov r13, qword ptr [rbp + 0x40]"})
    expect(TIMEOUT, {TIMEOUT+0x94: "mov r15, qword ptr [r12 + 0x10]",
                     TIMEOUT+0xED: "mov r13, qword ptr [r15 + 0x20]",
                     TIMEOUT+0x15B: "mov r12, qword ptr [r15 + 0x38]"})
    for a, off, dest in ((REPLY, 0x137, q.QUERY), (REPLY, 0x172, RESULT),
                         (RESULT, 0xA8, ERR), (RESULT, 0x152, OK), (OK, 0x4B, COUNT),
                         (OK, 0x74, HASH), (TIMEOUT, 0x14B, q.stream.socket.ENTRY)):
        edge(a, a+off, dest)


def roots(funcs, app, path):
    pending, writers = deque(), {}
    for tag, *_, clock, row in PATHS:
        for name in (tag, tag + "_at"):
            key, = [sym for sym in funcs if f"4diag{len(name)}{name}17h" in sym]
            (obj, sec), = funcs[key]
            pc = app.symbols[key]
            body = app.body(pc, obj.sh[sec][5])
            (off, callee), = [(off, p.symbol(obj.symbol(i))) for off, (kind, i, add) in
                              obj.relocations(sec).items() if kind == 4 and add == -4 and
                              "records3put" in obj.symbol(i)]
            require(body[off-1] == 0xE8 and r.destination(body, pc, off) == app.symbols[callee],
                    "linked caller")
            p.bind(writers, row, callee)
            if name == tag:
                require(off == 0x15D, "clock call")
                pending.append((clock, key, pc, obj, sec))
            print(name, hex(off-1), "row", hex(row))
    require(len(set(writers.values())) == len(PATHS), "aliasing rows")
    selected = []
    for line in path.read_text().splitlines():
        pair = re.search(r"'([^']+)' inlined into '([^']+7records3put17h[^']+)'", line)
        require(pair and pair[2] in (writers[REPLY], writers[DROP]), "decision owner")
        fn = pair[1].split("17h")[0]
        require(fn.endswith(("12begin_tagged", "4text", "17extend_from_slice")), "decision role")
        if fn.endswith("12begin_tagged"):
            selected.append(pair[2])
    require(sorted(selected) == sorted([writers[REPLY], writers[DROP]]), "two label decisions")
    return pending


def inspect(folder):
    app = elf.Image((folder / "hl").read_bytes())
    files = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-"))]
    funcs, objects = q.object_row(files)
    symbols = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    for slot in q.IMPORTS:
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    pending = roots(funcs, app, folder.parent / "decisions.log")
    hex_checks = {}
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
                if dest == q.HEX and label not in hex_checks:
                    hex_checks[label] = q.stream.check_hex(folder, app, label, app.symbols[label])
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
    require(len(hex_checks) == 1, "one hex definition")
    require(outside[TIMEOUT] == {1178} and outside[ERR] == {10330}, "open extents changed")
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
    return bytes(buf), dict(sha256=r.SHA, records=entries, hex_object_sha256=next(iter(hex_checks.values())))
