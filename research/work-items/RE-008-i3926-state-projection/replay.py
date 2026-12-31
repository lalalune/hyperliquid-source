"""Synthetic rows for the offline x86_115 interpreter. The node is data only."""
import hashlib
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from x86_115 import RDI, RSI, RDX, RAX

START = 0x5b9fda0
OUT, IT, NOW, STATE, ROWS, AUX, RESULT = [x.HEAP_BASE + offset for offset in
                                         (0, 256, 512, 1024, 4096, 8192, 16384)]
AGES = (0, 1, -1, 10**9, 1375000000, -2125000000, 999999999, 86400000000000)
KEYS = (0, 3, 5, 7)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def key(i):
    return i.to_bytes(20, "big")


def pack(*words):
    return struct.pack("<" + "Q" * len(words), *words)


def value(i):
    return pack(i, i + 10, 2**64 - 1 - i)


class Projection(x.Machine):
    """Extend scalar conversion only at the two signed nanosecond conversions."""

    def step_vector(self, row, op):
        if row.va in (0x5b9fec7, 0x5ba03df):
            need(op == "cvtsi2sd" and row.b == ("r", RSI) and row.a[1] == 0
                 and not self.encoding_rex(row) & 8, "nanosecond conversion")
            n = self.get(row.b, 4)
            self.set_low(0, x.to_bits(float(n - 2**32 if n >= 2**31 else n)))
            return
        super().step_vector(row, op)


def fixture(image, n, tree, large, patches=None):
    machine = Projection(image, patches)
    mem = machine.memory
    put, read = mem.put_bytes, mem.read
    spans = [ROWS + i * 128 for i in range(n)]
    # Time fields contain unique tokens. The calendar hook checks both by value.
    put(NOW, pack(555) + bytes(4))
    for i, p in enumerate(spans):
        put(p, key(i))
        put(p + 24, pack(i % 2, 0x8000000000000000 + i))
        put(p + 24 + 88, pack(i + 1) + bytes(4))
    if tree:
        put(IT, pack(0, 0, 0, 0, 0, 0, 0, 0, n))
    else:
        split = min(2, n)
        put(IT, pack(2, ROWS, ROWS + 128 * split, ROWS + 128 * split, ROWS + 128 * n))
    put(IT + 72, pack(NOW, STATE))
    context = STATE + 296
    if large:
        # A leaf with keys at +272 and 24-byte values at +8.
        put(context, pack(2**63, AUX, 0, len(KEYS)))
        put(AUX + 0x1ee, struct.pack("<H", len(KEYS)))
        for j, i in enumerate(KEYS):
            put(AUX + 0x110 + 20 * j, key(i))
            put(AUX + 8 + 24 * j, value(i))
    else:
        put(context, pack(8, AUX, 6, len(KEYS)))
        for j, i in enumerate(KEYS):
            p = AUX + 48 * ((6 + j) % 8)
            put(p, key(i))
            put(p + 24, value(i))
    trace = []

    def pair(m, first, second):
        m.regs[RAX] = first & x.MASK[8]
        m.regs[RDX] = second & x.MASK[8]
        m.keep_rdx = True

    def next_row(m):
        p = m.regs[RDI]
        left = read(p + 64, 8)
        if not left:
            return pair(m, 0, 0)
        mem.write(p + 64, 8, left - 1)
        q = spans[n - left]
        pair(m, q, q + 24)

    def delta(m):
        need(mem.bytes_at(m.regs[RDI], 12) == pack(555) + bytes(4), "current sample")
        i = read(m.regs[RSI], 8) - 1
        need(i == len(trace) and 0 <= i < n, "input timestamp")
        trace.append(i)
        pair(m, *divmod(AGES[i], 10**9))

    def compare(m):
        need(m.regs[RDX] == 20, "key width")
        lhs, rhs = (mem.bytes_at(m.regs[r], 20) for r in (RDI, RSI))
        m.regs[RAX] = ((lhs > rhs) - (lhs < rhs)) & x.MASK[8]

    def lookup(m):
        need(m.regs[RDI] == context, "ring address")
        k = int.from_bytes(mem.bytes_at(m.regs[RSI], 20), "big")
        pair(m, int(k not in KEYS), KEYS.index(k) if k in KEYS else 0)

    def allocation(m):
        need(m.regs[RDI] == 80 * max(4, n), "allocation size")
        m.regs[RAX] = RESULT

    for slot, hook in ((0x64e0fc0, delta), (0x64dfb50, compare), (0x64df480, allocation)):
        mem.statics[slot] = slot
        machine.slots[slot] = hook
    machine.calls = {0x513c2f0: next_row, 0x57f6cd0: lookup}
    machine.run(START, {RDI: OUT, RSI: IT})
    need(all(START <= i < START + 2298 for i in machine.seen), "outside collector")
    need(trace == list(range(n)) and read(OUT + 16, 8) == n, "ordered rows")
    need(read(OUT, 8) == (max(4, n) if n else 0) and read(OUT + 8, 8) == (RESULT if n else 8),
         "out vector")
    fields = [str(int(tree)), str(int(large)), str(n)]
    for i in range(n):
        p = RESULT + 80 * i
        need(mem.bytes_at(p, 20) == key(i), "output key")
        need(read(p + 24, 8) == i % 2, "score tag")
        if i % 2:
            need(read(p + 32, 8) == 0x8000000000000000 + i, "score")
        need(read(p + 40, 8) == int(i in KEYS), "extra tag")
        if i in KEYS:
            need(mem.bytes_at(p + 48, 24) == value(i), "extra payload")
        expected = struct.pack("<d", max(0., AGES[i] / 10**9))
        need(mem.bytes_at(p + 72, 8) == expected, "age")

        def optional(offset, count):
            if not read(p + offset, 8):
                return "0"
            return "1" + "".join(f":{read(p + offset + 8 * j, 8):016x}" for j in range(1, count + 1))

        fields.append(f"{mem.bytes_at(p, 20).hex()}/{optional(24, 1)}/{optional(40, 3)}/{read(p + 72, 8):016x}")
    return " ".join(fields), machine.seen


def cases(data):
    need(hashlib.sha256(data).hexdigest() == x.SHA256, "digest")
    image = x.Image(data)
    lines, seen = [], set()
    for tree in (False, True):
        for large in (False, True):
            for n in range(len(AGES) + 1):
                line, visited = fixture(image, n, tree, large)
                lines.append(line)
                seen.update(visited)
    return lines, sorted(seen)
