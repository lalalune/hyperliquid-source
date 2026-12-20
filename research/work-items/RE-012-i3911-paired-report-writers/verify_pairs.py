"""Follow four #115 producers through two independently placed writer families."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ref = HERE.parent / "RE-008-i3926-query-writers/verify.py"
spec = importlib.util.spec_from_file_location("pair_bindings", ref)
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
r, p, elf, require = q.r, q.p, q.elf, q.require

# Producer FDE, call, label LEA, label bytes, stack start, value source,
# clocked writer, row. Stack starts are relative to the producer's RSP.
PATHS = (
    (0x24240B0, 0x2424156, 0x242412F, b"Registering request", 0x60, "r13",
     0x2D4E520, 0x25EC850),
    (0x2ACCEE0, 0x2ACE421, 0x2ACE3EC, b"closing gossip stream because peer is already connected",
     0x2D0, "eax", 0x2D4E9C0, 0x25ED7F0),
    (0x5A7B2C0, 0x5A7BDE6, 0x5A7BDB1, b"Rpc requester request", 0x70, "rax",
     0x4E3D680, 0x50E3DC0),
    (0x4FAC470, 0x4FAC4C0, 0x4FAC49D, b"marking node_ip as verified", 0x10, "ebp",
     0x4E40010, 0x50E9340),
)
ROWS = [s[-1] for s in PATHS]
QROW, IROW, QCLOCK, ICLOCK = 0x50E3DC0, 0x50E9340, 0x4E3D680, 0x4E40010
IP, V4, BYTE = 0x5A2FF40, 0x50A2AD0, 0x50A3340
IP_KEY, LUT, BOUNDS = 0x93A200, 0x91B2FC, 0x64DF620
LOCS = (0x64A0D80, 0x64A0D98, 0x64A0DB0, 0x64A0D50, 0x64A0D38, 0x64A0D68)
LOW_LOCS = (0x6432818, 0x6432830, 0x6432848, 0x64327E8, 0x64327D0, 0x6432800)
# The bases are disjoint. Keep a separate link map per group of callers.
LOWER = {
    QROW: 0x25EC850, IROW: 0x25ED7F0, QCLOCK: 0x2D4E520, ICLOCK: 0x2D4E9C0,
    q.QUERY: 0x27860C0, IP: 0x26A71C0, V4: 0x25BD380, BYTE: 0x25BE0D0,
    r.ESC: 0x25BF330, r.STAMP: 0x2506050, r.DROP: 0x25F9BF0,
    r.RES: 0x231E050, q.GROW: 0x231DC90, q.LINER: 0x2DF6940,
    q.BUF: 0x2337A10, q.FILES: 0x2DD9980, IP_KEY: 0x5F3EDE,
    LUT: 0x5F1383, 0x91997F: 0x5F72D0, q.ROUND: 0x25B8C60, q.HASH: 0x2599420,
    q.DEC: 0x2E06970, q.RAW: 0x26310E0, 0x918564: 0x5F3CBB, 0x9254EA: 0x616EED,
    0x64A7FF0: 0x6451AA0, r.MSG: 0x5F2167, 0x64A1EA0: 0x6433B98,
    **dict(zip(LOCS, LOW_LOCS, strict=True)),
}


def line(payload):
    return [0x64DF480, r.STAMP, r.ESC, payload, r.FREE, r.FREE, r.DROP, r.FREE,
            q.LINE] + [r.RES]*7 + [q.R2, 0x64DF498, r.FREE, r.RESUME]


def clock(row):
    return [row if d == q.REQUEST else d for d in q.GOALS[q.CLOCK_REQUEST]]


# Extend a private instance of the earlier query replay. Reuse its ELF
# decoder, GOT and import rules, location checks, unwind reader and field
# validator unchanged.
q.DIRECT.update({QROW: "records3put", IROW: "records3put", IP: "diag..NodeIp",
                 V4: "Ipv4Addr", BYTE: "9format_u8"})
q.GOT[BOUNDS] = (0x1680CBF, "panic_bounds_check")
q.LITERALS.update({IP_KEY: b"Ip", LUT: p.DATA[r.DIGITS]})
for location, lineno in zip(LOCS, (773, 774, 775, 779, 783, 780), strict=True):
    q.LOCATIONS[location] = (b"src/ser/impls.rs", lineno, 9)
for dest, lower in LOWER.items():
    for mapping in (q.LITERALS, q.LOCATIONS, q.DIRECT):
        if dest in mapping:
            mapping[lower] = mapping[dest]

PLAN = {
    QROW: line(q.QUERY), IROW: line(IP), QCLOCK: clock(QROW), ICLOCK: clock(IROW),
    IP: [IP_KEY, r.ESC, V4]+[r.RES]*5,
    V4: [LUT, LUT, BYTE, BYTE, BYTE, r.ESC, r.RES, r.RES],
    BYTE: [LUT, LUT]+[v for loc in LOCS for v in (loc, BOUNDS)],
    **{a: q.GOALS[a] for a in (q.QUERY, q.ROUND, q.HASH, q.RAW, q.DEC, r.ESC, q.LINE,
                                r.RES, q.R2, q.GROW, q.GROW2, r.DROP, q.E2, q.LINER, q.FILES)},
}
q.GOALS.update(PLAN)
q.GOALS.update({LOWER[a]: [LOWER.get(v, v) for v in ends]
                for a, ends in PLAN.items() if a in LOWER})


def site(a, pc, dest):
    ins = {a+i.address: i for i in r.decode(r.body(a))}
    call = ins[pc]
    require(call.bytes[0] == 0xE8 and r.destination(call.bytes, pc, 1) == dest, "incoming call")
    return ins


def producer(path):
    a, pc, lea, text, sp, reg, clocked, row = path
    ops = site(a, pc, clocked)
    load = ops[lea]
    ptr = r.destination(load.bytes, lea, 3)
    require(load.mnemonic == "lea" and "rip" in load.op_str and
            r.read(ptr, len(text)) == text, "label")
    inline = row in (LOWER[IROW], IROW)
    width = "dword" if inline else "qword"
    expect = [f"qword ptr [rsp + {sp:#x}], {load.op_str.split(',')[0]}",
              f"qword ptr [rsp + {sp+8:#x}], {len(text):#x}",
              f"{width} ptr [rsp + {sp+16:#x}], {reg}"]
    stores = [i.op_str for at, i in ops.items() if lea < at < pc and i.mnemonic == "mov"
              and i.op_str.startswith(("qword ptr [rsp", "dword ptr [rsp"))]
    require(stores == expect and any(lea < at < pc and i.mnemonic == "lea" and
            i.op_str == f"rdx, [rsp + {sp:#x}]" for at, i in ops.items()), "input transfer")
    if row == QROW:
        require(ops[0x5A7BDC6].op_str == "rax, [rsp + 0x320]", "borrowed requester argument")
    site(clocked, clocked+0x165, row)
    field = q.GOALS[row][3]
    inside = site(row, row+0x134, field)
    key = row + (0x12A if inline else 0x10F)
    code = "4983c720" if inline else "4d8b7f20"
    require(inside[key].bytes.hex() == code and inside[row+0x22F].bytes[-1] == 10, "payload or LF")
    print(hex(pc), hex(ptr), text, "->", hex(clocked), hex(row), hex(field), "field", code)
    return dict(producer=a, call=pc, label=ptr, text=text.decode(), clock=clocked,
                row=row, value=field, transfer=r.read(lea, pc+5-lea).hex())


def roots(funcs, app):
    names = {}
    for tag, clock, row in (("query", QCLOCK, QROW), ("address", ICLOCK, IROW)):
        for entry in (tag, tag+"_at"):
            n, = [s for s in funcs if f"4diag{len(entry)}{entry}17h" in s]
            (obj, sec), = funcs[n]
            pc = app.symbols[n]
            code = app.body(pc, obj.sh[sec][5])
            (off, callee), = [(off, p.symbol(obj.symbol(i))) for off, (kind, i, add)
                              in obj.relocations(sec).items() if kind == 4 and add == -4 and
                              "records3put" in obj.symbol(i)]
            require(code[off-1] == 0xE8 and r.destination(code, pc, off) == app.symbols[callee],
                    "linked caller")
            if entry == tag:
                names[clock] = n
                require(off == 0x166, "clocked call site")
            p.bind(names, row, callee)
            print("caller", entry, hex(off-1), "row", hex(row))
    return names


def region(folder, app, funcs, objects, roots, mapping):
    # Definitions, live addresses and native addresses are bound afresh for
    # each placement. Never equate two local functions by symbol spelling.
    def native_key(dest):
        return mapping.get(dest, dest)

    names = {native_key(a): name for a, name in roots.items()}
    goals_by_pc = {native_key(a): q.GOALS[native_key(a)] for a in PLAN}
    functions = {(n, value) for n, kind, value in app._symtab(".symtab", ".strtab") if kind == 2}
    bodies, reports, bindings, definitions = {}, {}, {}, {}
    for a, goals in goals_by_pc.items():
        name = names[a]
        if a in definitions:
            obj, sec = definitions[a]
            require((obj, sec) in funcs[name], "definition identity")
        else:
            (obj, sec), = funcs[name]
        raw, native = obj.section(sec), r.body(a)
        require(len(raw) == len(native) == q.stream.target().frame(a)["range"],
                f"FDE extent {a:#x} {len(raw)} / {len(native)}")
        pc = bindings[a] if a in bindings else app.symbols[name]
        require((name, pc) in functions, "linked function")
        live = app.body(pc, len(raw))
        metadata = q.frame(obj, sec, app, pc, a)
        visible = []
        for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()), goals, strict=True):
            typ, want = q.role(dest)
            label = obj.symbol(i)
            require((kind, add) == (typ, -4) and raw[off:off+4] == bytes(4),
                    f"compiler operand {a:#x}+{off:#x}")
            actual = r.destination(live, pc, off)
            p.bind(bindings, dest, actual)
            if dest in q.IMPORTS:
                require(label == want, f"import {label}")
                p.import_at(app, actual, want)
            elif dest in q.GOT:
                require(want in label and r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == label,
                        f"GOT {dest:#x} {label}")
                if dest in (0x64E13D8, 0x64E13E0):
                    n = 256 if dest == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[label], n) == r.read(r.dyn[dest], n),
                            "escape data")
            elif dest in q.DIRECT:
                require(want in label, f"callee {dest:#x} {label}")
                key = p.symbol(label)
                require((key, actual) in functions, f"local symbol {key}")
                p.bind(names, dest, key)
                owner = obj.syms[i][2]
                if owner and dest in goals_by_pc:
                    p.bind(definitions, dest, (obj, owner))
            else:
                q.check_data(obj, i, objects, dest, app, actual)
            visible.append(dict(offset=off, width=4, kind=kind, addend=add, role=want, destination=dest))
        require(q.place(raw, a, visible, (pc, bindings)) == live, "local link")
        require(q.place(raw, a, visible) == native, "target placement")
        counts = p.compare(raw, native, visible)
        require(counts["relocation_qualified"], "fixed difference")
        print(hex(a), len(raw), "raw", counts["raw_equal_bytes"],
              "fixed", counts["equal_non_relocation_bytes"], "fields", len(visible),
              "sites", len(metadata["sites"]), r.sha(raw), r.sha(native))
        if a in ROWS:
            reports[a] = dict(start=a, end=a+len(raw), source_offset=0 if a == native_key(QROW) else 947,
                              source_body_sha256=r.sha(raw), target_body_sha256=r.sha(native),
                              relocations=visible, comparison=counts, **metadata)
            bodies[a] = raw
    # The test link folds the two equal 200-byte digit tables. In #115
    # serde_core and itoa each have a copy; both were checked in full.
    digits = [native_key(LUT), native_key(0x9254EA)]
    require(all(q.LITERALS[k] == p.DATA[r.DIGITS] for k in digits) and
            bindings[digits[0]] == bindings[digits[1]] and
            len(set(bindings.values())) == len(bindings)-1, "only the digit tables may alias")
    key = app.slots[bindings[q.HEX]]
    hex_sha = q.stream.check_hex(folder, app, key, app.symbols[key])
    return bodies[native_key(QROW)] + bodies[native_key(IROW)], reports, hex_sha


def inspect(folder, profile):
    sources = [producer(path) for path in PATHS]
    for slot in (r.COPY, r.RESUME, q.CLOSE):
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    app = elf.Image((folder / "hl").read_bytes())
    paths = [path for path in sorted(folder.glob("hl.*.o")) if
             path.name.startswith(("hl.node.", "hl.base.", "hl.impl_serde.", "hl.std-"))]
    funcs, objects = q.object_row(paths)
    names = roots(funcs, app)
    calls = profile.read_text().splitlines()
    require(len(calls) == 2 and all(sum("inlined into '" + names[a] + "'" in s for s in calls) == 1
                                   for a in (QROW, IROW)), "two selected owners")
    data, low, h1 = region(folder, app, funcs, objects, names, LOWER)
    second, high, h2 = region(folder, app, funcs, objects, names, {})
    require((data, h1) == (second, h2) and len(data) == 1894 and data[:947] != data[947:],
            "two distinct reusable object bodies")
    require(list(low) + list(high) == ROWS, "placement order")
    print("two regions,", len(PLAN)+1, "checks each, four 947-byte reports,", len(data), "object bytes")
    return data, dict(sha256=r.SHA, sources=sources, records=list(low.values())+list(high.values()),
                      hex_object_sha256=h1)
