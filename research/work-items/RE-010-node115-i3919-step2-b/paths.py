"""MIT. Compare Rust with statically interpreted #115 description operations."""
import struct
import subprocess

import x86_115 as x

CALLERS = (0x2C59960, 0x55CFE90, 0x55D1FF0)
# setter, GOT slot, site offset, book field, bucket stride, description, index lookup
ARMS = {
    4: (0x3C08910, 0x64E7D68, 0x191, 0x90, 160, 0x58, 0x3ED2280),
    6: (0x3C08D00, 0x64E7D90, 0x5CE, 0xD8, 120, 0x18, 0x3ED2B10),
}
CLONE, HASH = 0x141E750, 0x47172C0
OUT, STATE, ARG, ROWS, INPUT, COPY, PREV = (x.HEAP_BASE + n * 4096 for n in range(7))


def simulate(cpu, case, caller):
    op, route, count, key, length, old = case
    setter, _, offset, field, stride, desc, lookup = ARMS[op]
    m = cpu.memory
    m.reset(8 * 4096)
    cpu.seen.clear()
    events = []
    book = STATE + 0xd8
    table = book + field
    m.write(STATE + 0x2a8, 1, route == 2)
    m.write(table + 8, 8, ROWS)
    m.write(table + 16, 8, count)
    m.write(ARG, 8, (1 << 63) | op)
    m.write(ARG + 32, 8, key)
    sample = ("é" * (length // 2) + "x" * (length % 2)).encode()
    m.put_bytes(INPUT, sample)

    def header(size, ptr):
        return struct.pack("<QQQ", size, ptr if size else 1, size)

    m.put_bytes(ARG + 8, header(length, INPUT))
    for i in range(count):
        base = ROWS + stride * i
        m.write(base + stride - 8, 8, i + 1)
        m.put_bytes(base + desc, header(old, PREV + 64 * i))
        m.put_bytes(PREV + 64 * i, b'o' * old)
    before = bytearray(m.bytes_at(ROWS, 1024))
    original = m.bytes_at(ARG, 40)
    transferred = COPY if route else INPUT

    def alloc(c):
        assert c.regs[x.RDI] == length and length
        events.append("alloc")
        c.regs[x.RAX] = COPY

    def copy(c):
        assert (c.regs[x.RDI], c.regs[x.RSI], c.regs[x.RDX]) == (COPY, INPUT, length)
        events.append("copy")
        m.copy(COPY, INPUT, length)
        c.regs[x.RAX] = COPY

    def release(c):
        address, size, flags = (c.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        assert not flags and size
        if address == transferred:
            assert size == length
            events.append("free-new")
        else:
            assert (address, size) == (PREV + 64 * (key - 1), old)
            events.append("free-old")

    # Two or more entries exercise both actual call sites. Supply only the
    # delegated index result, checking its input map, ID and hash handoff.
    def hash_key(c):
        assert c.regs[x.RDX] == key
        events.append("hash")
        c.regs[x.RAX] = 77

    def index(c):
        assert c.regs[x.RDI] == table and c.regs[x.RSI] == 77
        assert m.read(c.regs[x.RDX], 8) == key
        events.append("lookup")
        c.regs[x.RAX] = int(1 <= key <= count)
        c.regs[x.RDX] = key - 1
        c.keep_rdx = True

    cpu.slots = {0x6355830: alloc, 0x64DF508: copy, 0x635DE30: release}
    cpu.calls = {HASH: hash_key, lookup: index}
    result = cpu.run(caller if route else setter, {
        x.RDI: OUT, x.RSI: STATE if route else book,
        x.RDX: 0 if route else key, x.RCX: ARG if route else ARG + 8,
    })
    assert result == OUT and m.bytes_at(ARG, 40) == original
    assert m.bytes_at(INPUT, length) == sample
    tag = m.read(OUT, 2)
    payload = {0x158: (24, 8), 0xfc: (8, 8), 0xfd: (8, 8), 0x193: (2, 1)}
    at, width = payload.get(tag, (0, 0))
    extra = m.read(OUT + at, width) if width else 0
    hit = 1 <= key <= count
    reached = not route or (hit and route == 1)
    assert (setter in cpu.seen) == reached
    if route:
        assert (caller + offset in cpu.seen) == (CLONE in cpu.seen) == reached
    expected = []
    if route == 1 and count > 1:
        expected += ["hash", "lookup"]
    if reached:
        if route and length:
            expected += ["alloc", "copy"]
            assert m.bytes_at(COPY, length) == sample
        if count > 1:
            expected += ["hash", "lookup"]
        if tag == 0x1a2:
            if old:
                expected.append("free-old")
            at = (key - 1) * stride + desc
            before[at:at + 24] = header(length, transferred)
        elif length:
            expected.append("free-new")
    assert events == expected, (case, events, expected)
    assert m.bytes_at(ROWS, 1024) == before
    return [tag, extra, key if tag == 0x1a2 else 0], events


def compare_paths(image, binary):
    def machine(patches=None):
        cpu = x.Machine(image, patches)
        cpu.real = {CLONE, *(v[0] for v in ARMS.values())}
        cpu.memory.statics = {k: image.relative()[k] for k in
                              (0x64DF710, 0x64DF480, 0x64DF4A0, 0x64E7D68, 0x64E7D90)}
        # A symbolic slot for the external memcpy import.
        cpu.memory.statics[0x64DF508] = 0x64DF508
        return cpu

    cases = [(op, route, *row) for op in ARMS for route in (0, 1) for row in (
        (0, 1, 3001, 3), (1, 9, 1, 3), (1, 1, 0, 3), (1, 1, 9, 0),
        (1, 1, 2999, 5), (1, 1, 3000, 3), (1, 1, 3001, 3), (1, 1, 3002, 0),
        (2, 1, 23, 7), (2, 2, 3000, 3), (2, 2, 3001, 3), (2, 9, 3001, 0),
        (2, 9, 0, 3),
    )] + [(op, 2, 1, 1, 3001, 5) for op in ARMS]
    inputs = "".join(" ".join(map(str, row)) + "\n" for row in cases)
    lines = subprocess.check_output([binary], input=inputs, text=True).splitlines()
    rows, cpu = [], machine()
    for case, line in zip(cases, lines, strict=True):
        rust = list(map(int, line.split()))
        for start in CALLERS if case[1] else (0,):
            target, events = simulate(cpu, case, start)
            assert rust == target, (case, hex(start), rust, target)
            rows.append(dict(case=case, entry=hex(start or ARMS[case[0]][0]),
                             rust=rust, target=target, events=events))
    changes = []
    for op, off in ((4, 0xa2), (6, 0x98)):
        va = ARMS[op][0] + off
        assert image.blob[image.offset(va)] == 0xb9
        mutant = machine({va: 0xb8})
        for caller in CALLERS:
            case = (op, 1, 2, 2, 3000, 3)
            actual, trace = simulate(mutant, case, caller)
            assert actual == [0x158, 3000, 0] and trace[-1] == "free-new"
            changes.append([hex(va), hex(caller), actual, trace])
    print(f"Rust {len(cases)} vectors, {len(rows)} static comparisons, "
          f"{len(changes)} changed 3000-byte decisions under 2999 limit")
    return dict(paths=rows, lowered_limit=changes)
