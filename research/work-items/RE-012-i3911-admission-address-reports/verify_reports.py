"""Follow the two address producers through both ELF placements and their vtables."""
from collections import defaultdict, deque
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ref = HERE.parent / "RE-012-i3911-paired-report-writers/verify_pairs.py"
spec = importlib.util.spec_from_file_location("pair_bindings", ref)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
q, r, p, elf, require = base.q, base.r, base.p, base.elf, base.require
socket = q.stream.socket

SERVER, RATE = 0x2AFA140, 0x59DB3A0
LIMIT, EXCESS = 0x25F1B40, 0x50E8D00
LIMIT_CLOCK, RATE_CLOCK = 0x2D4E080, 0x4E3ECC0
LABEL = b"Dropping tcp stream over concurrency limit"
CASES = {"socket": ("limit", LIMIT_CLOCK, LIMIT, 0x173),
         "ip": ("excess", RATE_CLOCK, EXCESS, 0x166)}
NEW = [LIMIT, EXCESS]
MALLOC, FREE, FAIL = 0x64DF480, r.FREE, 0x64DF498
WRITE, INDEX, UNWRAP = 0x64DF6F0, 0x64DF570, 0x64DF6A0
FMT, V6, V4, IP6 = 0x43B857, 0x25EB3A0, 0x25EB390, 0x50D8CF0
# The lower write_fmt refers to a second table with the same entries.
BUFFERS = {
    0x6432770: (0x5C4F330, 0x2A915C0, 0x2A916A0),
    0x644A750: (0x5C4F330, 0x2A915C0, 0x2A916A0),
    0x64A0CC0: (0x5C4F330, 0x50ED010, 0x50ED200),
}
ERRORS = {0x6433540: (0x2505CA0,), 0x64A19B0: (0x4FCD370,)}
TIME = {0x6431CD8: (0x25F9BC0, 0x25CEF50, 0x25F7AF0, 0x25F7D40),
        r.TABLE: (0x50EFEA0, 0x50B5FC0, 0x50ED0F0, 0x50ED1C0)}
TABLES = {**BUFFERS, **ERRORS, **TIME}
DISPLAY = {V4, V6, IP6, 0x26A1370, r.DISPLAY}
q.DIRECT.update({LIMIT: "records3put", EXCESS: "records3put", **{a: "Display" for a in DISPLAY}})
q.GOT.update({k: socket.SLOTS[k] for k in (WRITE, INDEX, UNWRAP, 0x64E11C8, 0x64E11C0)})
q.GOT[0x64E1F68] = (0x1689C10, "Ipv6Addr")
q.LITERALS.update({FMT: socket.DATA[FMT], 0x91B2B3: p.DATA[0x91B2B3], 0x5F133C: p.DATA[0x91B2B3],
                   0x5F21CA: socket.DATA[0x91C311], 0x91C311: socket.DATA[0x91C311],
                   0x91B2AE: b"Error", 0x5F1337: b"Error"})
q.LOCATIONS.update({0x64C1F38: socket.LOC[0x64C1F38], 0x64C1F68: socket.LOC[0x64C1F68],
                    0x64327B8: socket.LOC[0x64A0D20], 0x64327A0: socket.LOC[0x64A0D08],
                    0x64A0CF0: (b"/src/ser/impls.rs", 838, 13),
                    0x6431D08: (b"src/ser.rs", 451, 52), 0x649FFB8: (b"src/ser.rs", 451, 52)})
ordinary_role = q.role


def role(dest):
    if dest in DISPLAY:
        return 2, "Display"
    if dest in TABLES:
        return 2, "buffer methods" if dest in BUFFERS else (
            "timestamp methods" if dest in TIME else "format error methods")
    if dest == FMT:
        return 2, "single Display argument"
    return ordinary_role(dest)


q.role = role
LOW_ESC, LOW_RES, LOW_STAMP, LOW_DROP = [base.LOWER[k] for k in (r.ESC, r.RES, r.STAMP, r.DROP)]
STAMPS = {r.DISPLAY: 0x26A1370, r.TABLE: 0x6431CD8, 0x91B2B3: 0x5F133C,
          0x649FFB8: 0x6431D08, r.DROP: LOW_DROP, r.RES: LOW_RES, r.ESC: LOW_ESC,
          r.STAMP: LOW_STAMP, **dict(zip(TIME[r.TABLE], TIME[0x6431CD8], strict=True))}
COMMON = (r.ESC, r.RES, q.GROW, r.DROP, q.LINER, q.FILES)
q.GOALS = {
    LIMIT_CLOCK: [base.LOWER.get(a, a) for a in base.clock(LIMIT)],
    RATE_CLOCK: base.clock(EXCESS),
    LIMIT: [MALLOC, LOW_STAMP, FREE, LOW_ESC, V6, 0x6432770, FMT, WRITE, LOW_ESC, LOW_RES,
            V4, 0x6432770, FMT, WRITE, LOW_ESC, FREE, LOW_DROP, FREE, q.LINE, 0x64C1F38, INDEX]
           + [LOW_RES]*7 + [0x64327B8, 0x64327A0, 0x5F21CA, 0x6433540, UNWRAP]
           + [LOW_RES]*3 + [q.R2, FAIL, FREE, r.RESUME],
    EXCESS: [MALLOC, r.STAMP, r.STAMP, FREE, FREE, r.DROP, FREE, IP6, 0x64A0CC0, FMT,
             WRITE, r.ESC, base.V4, q.LINE] + [r.RES]*3 + [0x64C1F38, INDEX] + [r.RES]*2 +
            [0x91C311, 0x64A19B0, 0x64A0CF0, UNWRAP, q.R2, r.RES, r.RES, FAIL, FREE, r.RESUME],
    V6: [0x64E11C0], V4: [0x64E11C8], IP6: [0x64E1F68],
    0x2A915C0: [r.COPY, 0x64C1F68, 0x64DF520], 0x2A916A0: [0x644A750, WRITE],
    0x2505CA0: [0x5F1337],
    **{a: socket.HELPERS[a] for a in (0x5C4F330, 0x50ED010, 0x50ED200, 0x4FCD370)},
    **{a: r.GOALS[a] for a in (r.STAMP, r.DISPLAY, *TIME[r.TABLE])},
    **{STAMPS[a]: [STAMPS.get(v, v) for v in r.GOALS[a]]
       for a in (r.STAMP, r.DISPLAY, *TIME[r.TABLE])},
    **{a: q.GOALS[a] for a in COMMON + tuple(base.LOWER[k] for k in COMMON) +
                              (base.V4, base.BYTE, q.LINE, q.R2, q.GROW2, q.E2, q.BUF, q.E3)},
}


def table_methods(dest):
    if dest in TIME:
        return (0, 24, 32, 40), ("drop_in_place", "9write_str", "10write_char", "9write_fmt")
    if dest in BUFFERS:
        return (24, 32, 40), ("9write_str", "10write_char", "9write_fmt")
    return (24,), ("5ErrorNtB5_5Debug",)


def table(obj, i, objects, dest, app, addr, pending, funcs, reached):
    src, sec, offset = q.resolve(obj, i, objects)
    raw = src.section(sec)
    require(offset == 0 and len(raw) == (32 if dest in ERRORS else 48), "table size")
    want = r.read(dest, len(raw))
    linked = p.read(app, ".data.rel.ro", addr, len(raw))
    require(raw == want == linked, f"table layout {dest:#x}")
    offsets, roles = table_methods(dest)
    methods = src.relocations(sec)
    require(tuple(sorted(methods)) == offsets, "table slots")
    for off, stem, a in zip(offsets, roles, TABLES[dest], strict=True):
        kind, sym, add = methods[off]
        label = p.symbol(src.symbol(sym))
        require((kind, add) == (1, 0) and stem in label and r.dyn[dest+off] == a,
                f"table binding {dest+off:#x}")
        slot = app.slots[addr+off]
        require(slot == label, "table symbol")
        pc = app.symbols[slot]
        idx = src.syms[sym][2]
        if idx:
            definition = src, idx
        else:
            definition, = funcs[label]
        pending.append((a, label, pc, *definition))
    reached.add(dest)


def edge(start, pc, dest):
    code = r.body(start)
    ins = {start+x.address: x for x in r.decode(code)}
    op = bytes(ins[pc].bytes)
    require(len(op) == 5 and op[0] == 0xE8 and r.destination(op, pc, 1) == dest,
            f"call at {pc:#x}")
    print("edge", hex(pc), op.hex(), hex(dest))


def expect(start, items):
    instructions = {start+x.address: f"{x.mnemonic} {x.op_str}" for x in r.decode(r.body(start))}
    require(items.items() <= instructions.items(), f"transfer at {start:#x}")


def origins():
    # Distinguish the endpoint reported by the failed admission from the
    # previously extracted key used for the permit lookup.
    label = r.read(0x2AFAAAC, 7)
    require(label[:3] == bytes.fromhex("488d05") and r.destination(label, 0x2AFAAAC, 3) == 0x6061C2
            and r.read(0x6061C2, 42) == LABEL, "admission label")
    expect(SERVER, {
        0x2AFAA9B: "lock cmpxchg byte ptr [r12 + 0x10], cl",
        0x2AFAAB3: "mov qword ptr [rsp + 0xa8], rax",
        0x2AFAABB: "mov qword ptr [rsp + 0xb0], 0x2a",
        0x2AFAAC7: "mov word ptr [rsp + 0xb8], r13w",
        0x2AFAAD0: "mov dword ptr [rsp + 0xba], r14d",
        0x2AFAAD8: "movaps xmm0, xmmword ptr [rsp + 0x240]",
        0x2AFAAE0: "movups xmmword ptr [rsp + 0xbe], xmm0",
        0x2AFAAE8: "movups xmm0, xmmword ptr [rsp + 0x24a]",
        0x2AFAAF0: "movups xmmword ptr [rsp + 0xc8], xmm0",
        0x2AFAB00: "lea rdx, [rsp + 0xa8]",
        0x2AFAB14: "lock cmpxchg byte ptr [r15], cl",
        0x2AFAB1F: "lea rdi, [rsp + 0x328]",
    })
    edge(SERVER, 0x2AFAB0B, LIMIT_CLOCK)
    edge(SERVER, 0x2AFAB27, 0x2AB9750)
    expect(LIMIT_CLOCK, {LIMIT_CLOCK+0x4D: "movups xmmword ptr [rsp + 0x98], xmm0",
                         LIMIT_CLOCK+0x168: "lea rdx, [rsp + 0x88]"})
    edge(LIMIT_CLOCK, LIMIT_CLOCK+0x173, LIMIT)
    expect(LIMIT, {LIMIT+0xE7: "mov rbp, qword ptr [r12 + 0x10]",
                   LIMIT+0xEC: "mov rbx, qword ptr [r12 + 0x18]",
                   LIMIT+0x14B: "cmp word ptr [r12 + 0x20], 1",
                   LIMIT+0x152: "jne 0x240", LIMIT+0x158: "add r12, 0x24",
                   LIMIT+0x240: "add r12, 0x22",
                   LIMIT+0x3EA: "mov byte ptr [r15 + rax], 0xa"})
    edge(LIMIT, LIMIT+0x405, q.LINE)

    # The first key in a bucket reaches a date conversion only after the
    # charge exceeds the limit, insertion is new and the observer is active.
    expect(RATE, {
        0x59DB629: "cmp qword ptr [r13 - 0x10], r15",
        0x59DB62D: "jbe 0x307", 0x59DB62F: "lea rdi, [r14 + 0x1a0]",
        0x59DB64F: "mov ecx, eax", 0x59DB653: "test cl, cl", 0x59DB655: "jne 0x309",
        0x59DB661: "cmp qword ptr [r14 + 0x78], rcx", 0x59DB665: "je 0x309",
        0x59DB667: "lea r15, [r14 + 0x78]", 0x59DB66B: "add r14, 0x158",
        0x59DB672: "mov r12, rsp", 0x59DB675: "mov rdi, r12", 0x59DB678: "mov rsi, r14",
        0x59DB681: "movzx eax, byte ptr [rbx + 0x10]",
        0x59DB685: "mov byte ptr [rsp + 0x1c], al",
        0x59DB689: "movupd xmm0, xmmword ptr [rbx]",
        0x59DB68D: "movupd xmmword ptr [rsp + 0xc], xmm0",
        0x59DB698: "mov rsi, r15", 0x59DB69B: "mov rdx, r12",
    })
    edge(RATE, 0x59DB64A, 0x4EF8BB0)
    op = r.read(0x59DB67B, 6)
    require(op[:2] == bytes.fromhex("ff15") and r.destination(op, 0x59DB67B, 2) == 0x64DFFE8
            and r.dyn[0x64DFFE8] == 0x14C2C50, "bucket start")
    edge(RATE, 0x59DB69E, RATE_CLOCK)
    expect(RATE_CLOCK, {RATE_CLOCK+0x48: "movups xmmword ptr [rsp + 0x94], xmm0",
                        RATE_CLOCK+0x15B: "lea rdx, [rsp + 0x88]"})
    edge(RATE_CLOCK, RATE_CLOCK+0x166, EXCESS)
    expect(EXCESS, {EXCESS+0xAB: "lea rax, [r15 + 0xc]",
                    EXCESS+0x170: "lea rdi, [r15 + 0x19]",
                    EXCESS+0x174: "cmp byte ptr [r15 + 0x18], 1",
                    EXCESS+0x179: "jne 0x251",
                    EXCESS+0x2DF: "mov byte ptr [r12 + rax], 0xa"})
    for pos, target in ((0x67, r.STAMP), (0xD5, r.STAMP), (0x254, base.V4), (0x2F5, q.LINE)):
        edge(EXCESS, EXCESS+pos, target)


def adapter_roles(links):
    # One earlier raw section was reused for the three Display adapters.
    # Only commit the newly bound calling roles as supplementary evidence.
    parent = HERE.parent / "RE-001-node115-alt-serde-json-seq-tuples-w2"
    corpus = json.loads((parent / "census.json").read_bytes())
    data = (parent / "bodies.bin").read_bytes()
    require(corpus["target_sha256"] == r.SHA and r.sha(data) == corpus["bodies_sha256"],
            "previous adapter inventory")
    out = []
    for caller, pos, adapter in ((LIMIT, 0x19F, V6), (LIMIT, 0x281, V4), (EXCESS, 0x1BE, IP6)):
        item, = [w for w in corpus["windows"] if w["start"] == adapter]
        off, slot = item["body_offset"], q.GOALS[adapter][0]
        prior = data[off:off+9]
        require(item["end"] == adapter+9 and links[adapter] == r.sha(prior) == item["body_sha256"]
                and item["target_body_sha256"] == r.sha(r.body(adapter)), "adapter section")
        require(q.GOALS[caller][q.offsets(caller).index(pos)] == adapter, "adapter use")
        parent_va, role = q.GOT[slot]
        require(r.dyn[slot] == parent_va and q.offsets(adapter) == [5], "adapter slot")
        out.append(dict(caller=caller, field=pos, adapter=adapter, slot=slot,
                        formatter=parent_va, family=role, object_sha256=links[adapter]))
        print("address", hex(caller+pos), hex(adapter), hex(slot), hex(parent_va), role)
    require(len({item["object_sha256"] for item in out}) == 1 and
            len({item["formatter"] for item in out}) == 3, "three Display destinations")
    return out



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
    require(len(set(writers.values())) == len(CASES), "distinct writers")
    return pending


def inspect(folder):
    app = elf.Image((folder / "hl").read_bytes())
    files = [path for path in sorted(folder.glob("hl.*.o"))
             if path.name.startswith(("hl.node.", "hl.base.", "hl.std-", "hl.serde_core-"))]
    funcs, objects = q.object_row(files)
    symbols = {(n, pc) for n, kind, pc in app._symtab(".symtab", ".strtab") if kind == 2}
    for slot in q.IMPORTS:
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    pending = roots(funcs, app)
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
            elif dest in TABLES:
                table(obj, i, objects, dest, app, actual, pending, funcs, tables)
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
    require(tables == set(TABLES), "missing vtable")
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
    require(len(offsets) == 2, "distinct sections")
    print("functions", len(links), "link checks", len(checked),
          "placements", len(entries), "target bytes", sum(len(r.body(a)) for a in NEW),
          "object bytes", len(buf), "fields", sum(len(row["relocations"]) for row in entries),
          "ranges", sum(len(row["sites"]) for row in entries))
    return bytes(buf), dict(sha256=r.SHA, records=entries, adapters=adapter_roles(links),
                            tables={hex(k): list(TABLES[k]) for k in sorted(tables)})
