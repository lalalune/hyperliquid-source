"""Compare compiled and captured walker transitions on the same synthetic states."""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "inline-walk"))
import compare as c

t = c.t
state, out = t.NESTED_STATE, t.NESTED_OUT
t.filter_word = lambda k, salt=0: t.U64 if k % 3 == 0 else k


def tree(keys):
    rows = [(key, 0x55) for key in keys]
    return t.Node(rows[6:7], [t.Node(rows[:6]), t.Node(rows[7:])])


def prepare(rig, mask):
    def child(i):
        if i == 2:
            return t.InnerCollection("tree")
        if i == 3:
            return t.InnerCollection("ring", (), capacity=1, head=0)
        keys = range(13)
        if (i ^ mask) & 1:
            return t.InnerCollection("tree", tree=tree(k.to_bytes(20, "big") for k in keys))
        return t.InnerCollection("ring", range(13-mask//64), capacity=15, head=(mask+i) % 15)

    rows = [(bytes(range(i, i+20)), child(i)) for i in range(2, 15)]
    if mask & 2:
        outer = t.OuterCollection("tree", rows, tree(k for k, _ in rows))
    else:
        outer = t.OuterCollection("ring", rows, capacity=14, head=mask % 14)
    phase = t.NestedPhase(outer, child(15), bytes(range(15, 35)))
    rig.prepare_filtered(t.FilteredCase("mixed", phase, 17 if mask & 4 else t.U64))
    mem = rig.machine.memory
    rig.write_cursor(state+80, rig.inner_header(child(0), 0), 96)
    mem.put_bytes(state+160, bytes(range(20)))
    for offset, bit, word in [(80, 8, 1), (184, 16, 11)]:
        cell = t.FILTER_CELL + bit
        mem.write(cell, 8, word)
        mem.write(state+offset+72, 8, cell)
        if mask & bit:
            mem.write(state+offset, 8, 3)
    if mask & 32:
        mem.write(state, 8, 3)


def trace(va, mask, code=None):
    rig = t.FilteredRig(c.image)
    prepare(rig, mask)
    m = rig.machine
    mem = m.memory
    if code is not None:
        original = m.read_code

        def read(pc, n):
            if va <= pc < va+len(code):
                return code[pc-va:pc-va+n]
            return original(pc, n)
        m.read_code = read
    ring_writes = []
    write = mem.write
    read_mem = mem.read

    def observe(addr, n, value):
        if addr == state+144 and read_mem(state+80, 8) == 2:
            ring_writes.append(value)
        write(addr, n, value)

    mem.write = observe
    fetch = mem.bytes_at

    def watch(addr, n):
        if addr < state+152 and addr+n > state+144:
            assert read_mem(state+80, 8) in (0, 1), (hex(addr), n, read_mem(state+80, 8))
        return fetch(addr, n)

    mem.bytes_at = watch
    rows = []
    ends = 0
    for _ in range(60):
        mem.put_bytes(out, bytes([0xaa])*64)
        m.run(va, {t.RDI: out, t.RSI: state})
        tag = mem.read(out, 8)
        assert tag in (0, 1) and not (tag and ends)
        result = mem.bytes_at(out+8, 20) + mem.bytes_at(out+32, 8) if tag else b""
        rows.append((result, fetch(state, 288)))
        ends += 1-tag
        if ends == 2:
            return rows, ring_writes
    raise AssertionError("cursor did not drain")


raw, fields, mapping = c.bind(c.Object("inline/probe.libkeys.*rcgu.o"))


def digest(rows):
    return hashlib.sha256(b"".join(bytes([len(r)]) + r + s for r, s in rows)).hexdigest()


for va in t.FILTERED_WALKERS:
    linked = c.link(raw, fields, mapping, va)
    total = different = writes = 0
    summary = hashlib.sha256()
    pairs = set()
    for mask in range(13*64):
        length = 13-mask//64
        expected, a = trace(va, mask)
        actual, b = trace(va, mask, linked)
        heads = [(mask+i) % 15 for i in range(4, 15) if not (mask^i) & 1]
        assert a == ([] if mask & 32 else [0]+[max(0, h+length-15) for h in heads])
        assert b == ([] if mask & 32 else [0]+[length+h if h+length <= 15 else length for h in heads]), (mask,b)
        writes += len(a)
        if a:
            pairs.update((length, h) for h in heads)
        summary.update((digest(expected)+digest(actual)).encode())
        for i, ((r, x), (s, y)) in enumerate(zip(expected, actual, strict=True)):
            total += 1
            assert r == s and x[:144] == y[:144] and x[145:] == y[145:]
            if x != y:
                assert int.from_bytes(x[80:88], "little") in (2, 3)
                different += 1
                if not mask and i == 1:
                    print("first differing poll", i, r.hex(), x.hex(), y.hex())
        if mask < 64:
            print(hex(va), mask, len(expected), digest(expected), digest(actual), a, b)
    print(hex(va), "polls", total, "raw unequal", different, "ring installs", writes)
    assert different > 0
    print("length and head pairs", len(pairs), "trace pairs SHA256", summary.hexdigest())
    for offsets, displacement in [([0x110], 16), ([0x186, 0x1c1], 24)]:
        broken = bytearray(linked)
        for offset in offsets:
            assert broken[offset] == displacement
            broken[offset] -= 8
        baseline, _ = trace(va, 0)
        wrong, _ = trace(va, 0, broken)
        first = next(i for i, (x,y) in enumerate(zip(baseline, wrong)) if x[0] != y[0])
        print("selection corruption", offsets, "first divergence", first,
              baseline[first][0].hex(), wrong[first][0].hex())
