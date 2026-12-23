"""RE-012 #11361 #3921. Static aqav2 day history to final JSON in node #115. MIT."""

from datetime import date, timedelta
from hashlib import sha256
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "RE-015-i3921-info-reply-bytes-115"))
import verify as reply

x = reply.X
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CTX, STATE, EX, META, RECORD, DAYS = (reply.H + k for k in (0x800, 0x1000, 0x2000, 0x3000, 0x3900, 0x4000))
READ, COLLECT, PROJECT = 0x2A37270, 0x2CFD240, 0x2343D20
CLOCK, XADD = 0x64E1248, 0x2A3764B


def log(*parts):
    print(*parts, file=sys.stderr)


def inspect(image):
    def read(at, count):
        pos = image.offset(at)
        return image.blob[pos:pos + count]

    log("Linux x86-64 node #115", TARGET)
    for start in (READ, COLLECT, PROJECT, 0x238FBD0, 0x26D1DE0, 0x4F3F910, 0x231A4C0, 0x23A8620):
        _, end = image.exact_fde(start)
        log("FDE", hex(start), hex(end), sha256(read(start, end - start)).hexdigest())
    for site, to in ((0x29C9BAA, READ), (0x29CA34E, READ), (0x2A37BEE, COLLECT),
                     (0x2A37C85, COLLECT), (0x2CFD289, PROJECT), (0x2F00D28, 0x2EFBAD0)):
        row = x.decode(read, site)
        assert row.op == "call" and row.target == to
        log("call", hex(site), hex(to))
    assert image.relative()[0x64E8040] == 0x4F3F910
    assert image.relative()[0x64E4EC8] == 0x3C07600
    sym, = [s for at, kind, _, s in image.relocations() if at == CLOCK and kind == 6]
    offset = image.named[".dynsym"]["offset"] + 24 * sym
    pos = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, offset)[0]
    assert image.blob[pos:pos + 14] == b"clock_gettime\0"
    assert read(XADD, 5).hex() == "f0480fc107"
    table = read(0x7CAB68, 256 * 8)
    unit = 1.0
    for n in range(256):
        assert struct.pack("<d", unit) == table[n * 8:n * 8 + 8]
        if n == 25:
            assert unit != 1e25
            log("precision", n, unit.hex(), "literal", (1e25).hex())
        unit *= 10.0
    log("256 table entries", sha256(table).hexdigest())


def machine(image, patches):
    # Adapt the clock and uncontended unlock models from RE-015-i3921-token-annotation-115.
    m, heap = reply.machine(image, patches)
    mem = m.memory
    mem.reset(0x10000)

    def clock(vm):
        assert vm.regs[x.RDI] == 1
        mem.put_bytes(vm.regs[x.RSI], struct.pack("<QQ", 1, 0))
        vm.regs[x.RAX] = 0

    mem.statics[CLOCK] = 0x70003456
    m.slots[0x70003456] = clock
    vector = m.step_vector

    def step_vector(row, op):
        if op == "cvtsi2sd" and not m.encoding_rex(row) & 8:
            value = m.get(row.b, 4)
            value -= (value & 0x80000000) << 1
            m.set_low(row.a[1], x.to_bits(float(value)))
            return
        return vector(row, op)

    m.step_vector = step_vector
    m.cache[XADD] = x.Insn(XADD, 5, "xadd")
    step = m.step

    def unlock(row):
        if row.va != XADD:
            return step(row)
        at = m.regs[x.RDI]
        old = mem.read(at, 8)
        assert at == STATE + 0x6A8 and old == 16 and m.regs[x.RAX] == x.MASK[8] - 15
        mem.write(at, 8, old + m.regs[x.RAX])
        m.regs[x.RAX] = old
        m.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
        return row.next

    m.step = unlock
    return m, heap


def replay(image, name, rows, precision, *, head=0, tree=False, timed=False, patches=None):
    m, heap = machine(image, patches)
    mem = m.memory
    # One selected token (index 1), an empty exclusion set, no outcome links.
    mem.put_bytes(CTX, bytes(DAYS - CTX))
    mem.put_bytes(CTX, struct.pack("<QQQ", STATE, CTX + 0x40, 1))
    mem.write(STATE + 0x120, 8, 1)
    mem.write(STATE + 0x128, 4, 0 if timed else 1_000_000_000)
    mem.write(STATE + 0xB00, 8, EX)
    mem.put_bytes(EX + 0xB0, struct.pack("<QQ", META, 2))
    mem.write(META + 0x158 + 0x49, 1, precision)
    mem.put_bytes(EX + 0x398, struct.pack("<4Q", 1, RECORD, 0, int(rows is not None)))
    mem.write(RECORD, 8, 1)
    count = len(rows or [])

    def put(key, value, row):
        day, supply, rate, interest, active = row
        mem.write(key, 4, reply._packed_naive_date(day))
        mem.put_bytes(value, struct.pack("<QdQB7x", supply, rate, interest, active))

    if tree:
        assert rows == sorted(rows)
        root, height, n = reply.btree(reply.Builder(m, heap), reply.MAP_DAY_SUPPLY, rows, put)
        mem.put_bytes(RECORD + 0x28, struct.pack("<4Q", 1 << 63, root, height, n))
    else:
        mem.put_bytes(RECORD + 0x28, struct.pack("<4Q", count, DAYS, head, count))
        for i, row in enumerate(rows or []):
            key = DAYS + 40 * ((i + head) % count)
            put(key, key + 8, row)

    original = dict(heap.live)
    payload = reply.REPLY + 8
    assert m.run(READ, {x.RDI: payload, x.RSI: CTX}) == payload
    assert mem.read(STATE + 0x6A8, 8) == 0 and XADD in m.seen
    assert {0x3C07600, 0x24C9760} <= m.seen
    cap, ptr, height, length = struct.unpack("<4Q", mem.bytes_at(payload, 32))
    if rows is None:
        assert cap == (1 << 63) + 1 and COLLECT not in m.seen
        length = 0
    else:
        assert {COLLECT, PROJECT, 0x231A4C0} <= m.seen
        assert (0x2A37C85 if timed else 0x2A37BEE) in m.seen
        assert (0x26D1DE0 in m.seen) == (2 <= count <= 20)
        assert (0x4F3F910 in m.seen) == (count >= 21)
        assert (0x238FBD0 in m.seen) == tree
        assert (0x23A8620 in m.seen) == (length > 64)
        assert (cap == 1 << 63) == (length > 64)
        if not patches:
            expected = {day: fields for day, *fields in rows}
            assert length == len(expected)
            if length <= 64:
                assert height == 0
                unit = struct.unpack_from("<d", image.blob, image.offset(0x7CAB68) + precision * 8)[0]
                for i, (day, (supply, rate, interest, active)) in enumerate(sorted(expected.items())):
                    at = ptr + 40 * i
                    assert mem.read(at, 4) == reply._packed_naive_date(day)
                    assert mem.bytes_at(at + 8, 25) == struct.pack(
                        "<dddB", float(supply) / unit, rate, float(interest) / unit, active)
    # Carry the returned header and its allocations directly into the #115 writer.
    steps = m.steps
    mem.write(reply.REPLY, 8, 55)
    assert m.run(reply.SELECTOR, {x.RDI: reply.OUT, x.RSI: reply.REPLY}) == reply.OUT
    assert mem.read(reply.OUT + reply.STATUS, 2) == 200
    assert 0x2EFBAD0 in m.seen
    if length:
        assert {0x2EB7720, 0x1628BC0, 0x2F14150, 0x44A61D0} <= m.seen
    assert original.items() <= heap.live.items() and len(heap.live) == len(original) + 4
    body = mem.bytes_at(mem.read(reply.OUT + reply.BODY_PTR, 8), mem.read(reply.OUT + reply.BODY_LEN, 8))
    log(name, "source", "tree" if tree else "ring", head, count, "precision", precision,
        "destination", hex(cap), length, "steps", steps, m.steps - steps, sha256(body).hexdigest())
    print(name, body.decode(), sep="\t")
    return body


def check(image):
    inspect(image)
    maximum = (1 << 64) - 1
    assert replay(image, "absent", None, 6) == b"null"
    assert replay(image, "empty", [], 6) == b"[]"
    example = [((2024, 3, 9), 5_000_000_000_000, 0.045, 616_430_000, True)]
    example_body = replay(image, "example", example, 6)
    assert replay(image, "timed", example, 6, timed=True) == example_body
    replay(image, "rounding", [((2024, 2, 29), 1_500_000_000_000_000, 0.04,
                                500_000_000_000_000, True)], 25)
    replay(image, "tiny", [((2024, 1, 1), maximum, -0.0, maximum, False)], 255)
    replay(image, "years", [((10000, 1, 1), 1, -0.0, 0, False),
                            ((0, 1, 1), maximum, 0.125, 1 << 63, True),
                            ((-1, 12, 31), (1 << 53) + 1, 1.0, 17, False)], 0)
    mixed = [((2024, 3, 1), 19, 0.25, 42, True),
             ((2024, 2, 29), 2_000_000, 0.125, 300, False),
             ((2024, 3, 1), 10_000_001, 0.5, 4, False)]
    replay(image, "wrapped", mixed, 6, head=2)
    baseline = replay(image, "pair", mixed[:2], 6)
    for va, old, flip in ((0x2343E4E, 0x49, 1), (0x234410F, 0x49, 1), (0x2343E61, 8, 8),
                          (0x2343E3E, 16, 16), (0x26D1E44, 0x7D, 1)):
        assert image.blob[image.offset(va)] == old
        assert replay(image, f"flip-{va:x}", mixed[:2], 6, patches={va: old ^ flip}) != baseline
    sequence = []
    for i in range(65):
        day = date(2024, 1, 1) + timedelta(days=i)
        sequence.append(((day.year, day.month, day.day), i, 0.125, i * 2, i % 2))
    for n in (20, 21, 64, 65):
        body = replay(image, f"ring-{n}", sequence[:n][::-1], 8, head=3)
    assert replay(image, "tree-65", sequence, 8, tree=True) == body
    assert replay(image, "duplicate-66", [mixed[0]] + sequence, 8, head=2) == body


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("run with assertions enabled")
    check(x.load_image(expected=TARGET))
