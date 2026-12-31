"""RE-004 #3908. Static differential at the owner -> slot -> ID iterator boundary."""
import io
import json
from pathlib import Path
import struct
import sys

sys.path[:0] = ["research/work-items/RE-004-node115-spot-slot-collection", "tools"]
import census as slots
import x86_115 as x

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CONVERT, SEARCH, COLLECT, CMP = 0x23e0c90, 0x24c6ea0, 0x22bb2f0, 0x64dfb50
THUNK = 0x7000000  # Object-only label for the Rust search wrapper.
LENGTH = {CONVERT: 601, SEARCH: 455}
read, check, sha = slots.read, slots.check, slots.sha
BOOK = x.HEAP_BASE
OWNER, OUT, RING, TREE = [BOOK + i for i in (0x300, 0x400, 0x800, 0x2000)]
FILL = bytes([0x5a]) * 112


def pack(*args):
    return struct.pack("<" + "Q"*len(args), *args)


def frame(im, obj, name, f, size):
    eh = obj.get_section_by_name(".eh_frame").data()
    table = obj.get_section_by_name(".symtab")
    links = []
    for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        sym = table.get_symbol(r["r_info_sym"])
        label = sym.name or obj.get_section(sym["st_shndx"]).name
        if label == ".text." + name:
            check((r["r_info_type"], r["r_addend"]) == (2, 0), "PC32 frame reference")
            links.append(r["r_offset"] - 8)
    pos, = links
    cie = pos + 4 - struct.unpack_from("<I", eh, pos+4)[0]
    check(eh[cie:cie+24] == read(im, f["cie"], 24) and f["lsda"] is None, "CIE/LSDA")
    a = eh[pos:pos+4+struct.unpack_from("<I", eh, pos)[0]]
    b = read(im, f["fde"], 4+struct.unpack("<I", read(im, f["fde"], 4))[0])
    check(struct.unpack_from("<I", a, 12)[0] == size, "source FDE range")
    check((a[12:] == b[12:]) == (f["start"] == SEARCH), "range and CFI")
    return dict(**f, cie_bytes=eh[cie:cie+24].hex(), source_fde=a.hex(), target_fde=b.hex())


def evidence(im, directory, old):
    objects = [slots.ELFFile(io.BytesIO(p.read_bytes())) for p in directory.glob("probe.probe*.rcgu.o")]
    frames = {f["start"]: f for f in slots.base.eh_frame_records(im.blob, im.sections)[1]
              if f["start"] in LENGTH}
    context = json.loads((slots.HERE / "context.json").read_bytes())
    # Require the same collector in the same build as this converter.
    bodies, census = slots.run(directory)
    check(bodies == (slots.HERE/"bodies.bin").read_bytes(), "snapshot")
    elf = slots.ELFFile(io.BytesIO(im.blob))
    rela = elf.get_section_by_name(".rela.dyn")
    entry, = [r for r in rela.iter_relocations() if r["r_offset"] == CMP]
    check(entry["r_info_type"] == 6 and entry["r_addend"] == 0 and
          elf.get_section(rela["sh_link"]).get_symbol(entry["r_info_sym"]).name == "memcmp", "GLOB_DAT")
    raw, proof, targets = {}, {}, {}
    symbols = [(SEARCH, "16binary_search_by17")]
    if old:
        symbols.append((THUNK, "5probe6search17"))
    symbols.append((CONVERT, "5probe7convert17" if old else ".text.convert"))
    for va, pattern in symbols:
        obj, sec = next_unique(objects, pattern)
        name = sec.name[6:]
        sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
        data = raw[va] = sec.data()
        check(sym["st_size"] == len(data) and sym["st_value"] == 0 and
              sym["st_info"]["type"] == "STT_FUNC" and
              obj.get_section(sym["st_shndx"]).name == sec.name, "source extent")
        refs = slots.base.references(obj, name)
        rows = [[off, k, ad, s.name or obj.get_section(s["st_shndx"]).name]
                for off, (k, ad, s) in sorted(refs.items())]
        p = proof[hex(va)] = dict(name=name, source_length=len(data), fields=rows,
                                  source_sha256=sha(data))
        if va == THUNK:
            check(data == bytes.fromhex("e900000000") and rows ==
                  [[1, 4, -4, proof[hex(SEARCH)]["name"]]], "wrapper")
            continue
        check(im.exact_fde(va) == (va, va+LENGTH[va]), "target extent")
        target = targets[va] = read(im, va, LENGTH[va])
        p.update(frame=frame(im, obj, name, frames[va], len(data)), target_sha256=sha(target),
                 equal_positions=sum(a == b for a, b in zip(data, target)))
        if va == SEARCH:
            check(rows == [[i, 9, -4, "memcmp"] for i in [68, 224, 266, 365, 408]], "search RELA")
            placed = bytearray(data)
            for off in refs:
                check(data[off-2:off+4] == b"\xff\x15"+bytes(4), "indirect operand")
                struct.pack_into("<i", placed, off, CMP-va-off-4)
            check(placed == target, "placed search")
            p["source_hex"] = data.hex()
        else:
            if old:
                check(data.hex() == context["source_hex"] and rows == context["source_fields"] and
                      rows[1][3] == ".text."+proof[hex(THUNK)]["name"], "old search wrapper")
            else:
                check(len(data) == 574 and rows == [[85, 9, -4, "memcmp"],
                      [259, 4, -4, proof[hex(SEARCH)]["name"]],
                      [453, 4, -4, census["records"][0]["name"]]], "new call edges")
                p["source_hex"] = data.hex()
            check(rows[2][3] == census["records"][0]["name"], "same collector")
            check(sha(target) == context["target"][2], "converter")
            p["calls"] = slots.base.callers(im, va, [0x22b3e0e])
    return targets, raw, proof


def next_unique(objects, pattern):
    pair, = [(o, s) for o in objects for s in o.iter_sections()
             if s.name.startswith(".text.") and pattern in s.name]
    return pair


def machine(im, bodies):
    # Restrict interpretation to predecoded rows. Only object RELA operands
    # receive logical destinations. No patching or native execution.
    m = x.Machine(im)
    source = len(bodies[CONVERT]) != LENGTH[CONVERT]
    for va, data in bodies.items():
        pos = va
        while pos < va+len(data):
            row = x.decode(lambda a, n: data[a-va:a-va+n], pos)
            if row.op in ("call", "jmp") and source:
                if va == THUNK:
                    row.target = SEARCH
                elif row.op == "call":
                    calls = {263: THUNK, 464: COLLECT} if THUNK in bodies else {259: SEARCH, 453: COLLECT}
                    row.target = calls[row.next-va-4]
            if row.rip_at is not None:
                attr = "a" if row.op == "calli" else "b"
                op = getattr(row, attr)
                check(op == ("m", None, None, 1, row.next if source else CMP, False), "memcmp GOT")
                if source:
                    setattr(row, attr, ("m", None, None, 1, CMP, False))
            m.cache[pos] = row
            pos = row.next
        check(pos == va+len(data), "instruction extent")

    def bounded(a, n):
        for base, buf in bodies.items():
            if base <= a and a+n <= base+len(buf):
                return buf[a-base:a-base+n]
        raise ValueError("outside decoded bodies")
    m.read_code = bounded
    m.real = {THUNK if THUNK in bodies else SEARCH}
    m.memory.statics = {CMP: CMP}
    return m


def key(v):
    return bytes(range(18)) + (v+248).to_bytes(2, "big")


def case(m, kind, n, head, query, empty=False, bad_index=False, poison=False):
    mem = m.memory
    mem.reset(0x16000)
    mem.put_bytes(OUT, FILL)
    mem.put_bytes(OWNER, key(query))
    trace = []
    keys = {}
    values = {}

    def add(node, i, k):
        addr = node+0x3d0+20*i if node else RING+112*((head+i)%16)
        value = node+8+88*i if node else addr+24
        mem.put_bytes(addr, key(k))
        keys[addr] = k
        desc = (0, 0xdead if poison else 0, 0) if empty else (BOOK+0x20000+256*k, k%3, 400+k)
        mem.put_bytes(value+64, pack(*desc))
        values[k] = desc
    if kind == "ring":
        mem.put_bytes(BOOK+232, pack(16, RING, head, n))
        for i in range(n):
            add(0, i, i*2)
    else:
        root = TREE if kind != "null" else 0
        depth = int(kind == "branch")
        mem.put_bytes(BOOK+232, pack(1<<63, root, depth, n+6*(n+1)*depth))
        mem.write(TREE+0x4ae, 2, n)
        for i in range(n):
            add(TREE, i, 14*i+12 if depth else i*2)
        if depth:
            for j in range(n+1):
                child = TREE+0x800*(j+1)
                mem.write(TREE+0x4b0+8*j, 8, child)
                mem.write(child+0x4ae, 2, 6)
                for i in range(6):
                    add(child, i, 14*j+2*i)

    def compare(cpu):
        a, b, length = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        check(length == 20 and (b if kind == "ring" else a) == OWNER, "comparison ABI")
        k = keys[a if kind == "ring" else b]
        trace.append(k)
        left, right = mem.bytes_at(a, 20), mem.bytes_at(b, 20)
        cpu.regs[x.RAX] = (255 if left > right else -255 if left < right else 0) & 0xffffffff

    observed = {}

    def collect(cpu):
        dst, src = cpu.regs[x.RDI], cpu.regs[x.RSI]
        root, height, size = values[query]
        if poison:
            observed["inactive_heights"] = [mem.read(src+i, 8) for i in (24, 56)]
            if THUNK in m.cache:
                height = 0
        cursor = (int(bool(root)), 0, root, height)
        check(mem.bytes_at(src, 80) == pack(*cursor, *cursor, size, BOOK+128), "collector argument")
        trace.append("snapshot")
        mem.put_bytes(dst, pack(*output))

    def invalid(cpu):
        cpu.regs[x.RAX] = 0
        cpu.regs[x.RDX] = n
        cpu.keep_rdx = True

    output = (0, 0, 0) if empty or query % 4 == 2 else (BOOK+0x38000, 1, 15)
    m.slots = {CMP: compare}
    m.calls = {COLLECT: collect}
    old = m.real
    if bad_index:
        m.calls[next(iter(old))] = invalid
        m.real = set()
    try:
        result = m.run(CONVERT, {x.RDI: OUT, x.RSI: BOOK, x.RDX: OWNER})
    finally:
        m.real = old
    if query not in values or bad_index:
        expected = pack(2) + FILL[8:]
        check("snapshot" not in trace, "snapshot on miss")
    else:
        root, height, size = output
        cursor = (int(bool(root)), 0, root, height)
        expected = pack(*cursor, *cursor, size, BOOK) + key(query) + FILL[100:]
        check(trace.count("snapshot") == 1, "snapshot count")
    check(mem.bytes_at(OUT, 112) == expected, "iterator result")
    if THUNK not in m.cache:
        check(result == OUT, "target sret")
    if poison:
        observed["returns_sret"] = result == OUT
        return observed
    if kind == "ring" and not bad_index:
        # Also check the insertion index discarded by the converter on error.
        previous = trace.copy()
        trace.clear()
        tag = m.run(SEARCH, {x.RDI: BOOK+232, x.RSI: OWNER})
        check((tag, m.regs[x.RDX]) == (int(query not in values), sum(k < query for k in values)),
              "Result tag and logical index")
        check(trace == [k for k in previous if k != "snapshot"], "search ordering")
        return previous
    return trace


def fixtures():
    for head in range(16):
        for n in [0, 1, 2, 5, 9, 15, 16]:
            for query in range(-1, 2*n+1):
                yield "ring", n, head, query
    for n in (0, 1, 5, 11):
        for query in range(-1, 2*n+1):
            yield "leaf", n, 0, query
    for n in (1, 3, 11):
        for query in range(-1, 14*(n+1)-1):
            yield "branch", n, 0, query
    yield "null", 0, 0, 0
    yield "ring", 3, 15, 0, True
    yield "branch", 3, 0, 26, True
    yield "ring", 3, 13, 4, False, True


def coverage(m, bodies):
    stats = {}
    for va, buf in bodies.items():
        rows = [row for a, row in m.cache.items() if va <= a < va+len(buf)]
        missed = [hex(row.va-va) for row in rows if row.va not in m.seen]
        stats[hex(va)] = dict(total=len(rows), missed_offsets=missed)
    return stats


def mutations(im, target):
    errors = {}
    # Alter semantic operands in transient copies, bypassing the initial SHA check.
    tests = [
        (0x23e0d2a, 20, 19, ("leaf", 2, 0, 2)),
        (0x23e0d44, 88, 80, ("leaf", 2, 0, 2)),
        (0x23e0db1, 0x83, 0x87, ("ring", 3, 0, 2, False, True)),
        (0x23e0ddf, 112, 104, ("ring", 3, 15, 4)),
        (0x23e0de7, 24, 16, ("ring", 3, 15, 4)),
        (0x23e0df8, 64, 56, ("leaf", 2, 0, 0)),
        (0x23e0e10, 80, 72, ("leaf", 2, 0, 0)),
        (0x23e0e8b, 16, 12, ("leaf", 2, 0, 0)),
        (0x23e0ec4, 72, 64, ("leaf", 2, 0, 0)),
        (0x24c6eda, 20, 19, ("ring", 3, 15, 4)),
        (0x24c6f33, 112, 104, ("ring", 3, 7, 2)),
    ]
    for addr, old, new, fixture in tests:
        va = SEARCH if addr >= SEARCH else CONVERT
        body = bytearray(target[va])
        check(body[addr-va] == old, hex(addr))
        body[addr-va] = new
        mutant = machine(im, {**target, va: bytes(body)})
        try:
            case(mutant, *fixture)
        except (ValueError, KeyError, x.Halt) as exc:
            errors[hex(addr)] = [old, new, fixture, type(exc).__name__, str(exc)]
        else:
            raise ValueError("survived "+hex(addr))
    return errors


def run(path, old):
    im = x.load_image(expected=DIGEST)
    target, source, proof = evidence(im, path, old)
    machines = [machine(im, target), machine(im, source)]
    traces, examples, counts = [], {}, {}
    for fixture in fixtures():
        l, r = (case(m, *fixture) for m in machines)
        check(l == r, "comparison order")
        traces.append([fixture, l])
        kind = fixture[0] + ("_hit" if "snapshot" in l else "_miss")
        counts[kind] = counts.get(kind, 0) + 1
        if kind not in examples or len(l) > len(examples[kind][1]):
            examples[kind] = [fixture, l]
    a, b = coverage(machines[0], target), coverage(machines[1], source)
    print("coverage", a, b)
    print("cases", len(traces), counts)
    inactive = [case(m, "leaf", 2, 0, 0, empty=True, poison=True) for m in machines]
    check(inactive == [dict(inactive_heights=[0xdead]*2, returns_sret=True),
                       dict(inactive_heights=[0 if old else 0xdead]*2, returns_sret=not old)], "inactive")
    print("inactive height and sret", inactive)
    errors = mutations(im, target)
    print("rejected", len(errors))
    return dict(sha256=DIGEST, compiled=proof, target_coverage=a, source_coverage=b,
                cases=len(traces), inactive_target_source=inactive, groups=counts, examples=examples, rejected=errors,
                traces_sha256=sha(json.dumps(traces, sort_keys=True).encode()), new_windows=0)


if __name__ == "__main__":
    data = (json.dumps(run(Path(sys.argv[1]), sys.argv[2] == "old"), sort_keys=True, indent=2)+"\n").encode()
    output = Path(__file__).with_name(sys.argv[2]+".json")
    if sys.argv[3:] == ["--generate"]:
        output.write_bytes(data)
    check(output.read_bytes() == data, output.name)
    print(output.name, sha(data))
