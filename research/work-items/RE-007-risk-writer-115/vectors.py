"""Offline replay of the writer and occupied position value computation."""
from collections import Counter
from pathlib import Path
import hashlib
import itertools
import struct
import sys

sys.path.insert(0, "tools")
import x86_115 as x

WRITER, UPDATE, ENTRY, SEARCH = 0x4487910, 0x4203320, 0x3cd25c0, 0x455cb20
STATE, FILL, BOOK, ROWS = (x.HEAP_BASE + i * 0x1000 for i in range(4))
SIDE = [bytes(range(i, i + 20)) for i in (0x31, 0x61)]
MAX, UMAX = (1 << 63) - 1, (1 << 64) - 1
LOCATIONS = {0x6482758: "quantity", 0x6493638: "previous", 0x6483ec8: "product"}


def need(condition, what):
    if not condition:
        raise ValueError(what)


HASH, HASH_BYTES, FIND, RESOLVE = 0x4717440, 0x45927a0, 0x3ee6740, 0x4717ed0
RESIZE, TOTAL, DEFAULT, LOOKUP = 0x4206f70, 0x3ccaf90, 0x3f15db0, 0x45547e0
TOUCH, META, TIER, INSERT = 0x3708fc0, 0x420adb0, 0x3c43150, 0x4546900
NOTIFY, NOTICE_LOOKUP, SHIFT = 0x44831a0, 0x4717860, 0x45729b0
LEAF, ASSETS = STATE + 0x900, STATE + 0xb00
REAL = (TOUCH, META, TIER, INSERT, NOTIFY, NOTICE_LOOKUP, SHIFT, UPDATE, ENTRY, SEARCH, HASH, HASH_BYTES, FIND, RESOLVE, RESIZE, TOTAL, DEFAULT, LOOKUP)
CTRL, TOTALS = STATE + 0x800, STATE + 0xc00


class Capture(x.Machine):
    def step(self, row):
        if row.va in (RESIZE, TOUCH, NOTIFY):
            self.watch(self, row.va)
        return super().step(row)


class Writer:
    def __init__(self, image, patches=None):
        self.m = m = Capture(image, patches)
        self.mem = m.memory
        self.read = self.mem.read
        self.mem.statics.update({slot: ptr for slot, ptr in image.relative().items()
                                 if 0x64df000 <= slot < 0x64f0000})
        m.real = frozenset(REAL)
        m.slots.update({0x6355830: self.malloc, 0x141e251: self.oom})
        m.watch = self.observe
        # Empty built-in zero after the LazyLock has initialized.
        need(image.relative()[0x64fb8f0] == 0x38dfb50, "initializer")
        self.mem.statics[0x64fd8f0] = 0
        for j, word in enumerate([0, 8, 0, 0]):
            self.mem.statics[0x64fb8f0 + 8*j] = word
        self.hashes = {}
        for key in SIDE:
            self.mem.put_bytes(FILL, key)
            self.hashes[key] = m.run(HASH, {x.RDI: 31, x.RSI: 67, x.RDX: FILL})
        m.slots.update({0x1680c30: self.failed, 0x1680c10: self.failed, 0x4524e40: self.event})

    def put(self, addr, fmt, *args):
        self.mem.put_bytes(addr, struct.pack('<' + fmt, *args))

    def malloc(self, m):
        need(m.regs[x.RDI] == 232, "account leaf allocation")
        m.regs[x.RAX] = 0 if self.oom_case else LEAF

    def oom(self, m):
        need((m.regs[x.RDI], m.regs[x.RSI]) == (8, 232), "allocation error layout")
        raise x.Panicked("allocation")

    def observe(self, m, va):
        if va == RESIZE:
            self.resize(m)
            return
        if va == NOTIFY:
            need(self.mem.bytes_at(m.regs[x.RSI], 20) == self.key and
                 [m.regs[r] for r in (x.RDI, x.RDX, x.RCX)] == [STATE + 0xa8, 1, 3],
                 "leverage callback")
            self.calls.append("notify")
            return
        vacant = m.regs[x.RSI]
        need(self.read(vacant, 8) == STATE + 0x128, "touched set")
        need(self.mem.bytes_at(vacant + 0x20, 20) == self.key, "touched account")
        self.calls.append("touched")

    def resize(self, m):
        args = [m.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8)]
        need(args == [1, self.stored & UMAX, self.stored & UMAX, BOOK + 32, STATE + 0xf0],
             "quantity continuation operands")
        ctx = m.regs[x.R9]
        need(self.mem.bytes_at(ctx, 20) == self.key and self.read(ctx + 24, 8) == STATE + 0xa8,
             "notification payload")
        self.calls.append("resize")

    def failed(self, m):
        if m.regs[x.RDI] == 0x6483ec8:
            raise x.Panicked("product")
        loc = m.regs[x.R8]
        need(loc in (0x6482758, 0x6493638), "signed conversion")
        msg, table = {0x6482758: (0x7c95fa, 0x6484120), 0x6493638: (0x7db94c, 0x6493768)}[loc]
        need([m.regs[r] for r in (x.RDI, x.RSI, x.RCX)] == [msg, 43, table], "conversion diagnostics")
        raise x.Panicked(LOCATIONS[loc])

    def event(self, m):
        loc = m.regs[x.RSI]
        need(m.regs[x.RDI] == 0 and loc in (0x6482770, 0x6483ee0), "saturation event")
        self.events.append("size" if loc == 0x6482770 else "value")

    def run(self, case, fail=False):
        self.oom_case = fail
        fresh, selector, tag, old, stored, price, qty, added, previous = case
        self.mem.reset(0x4000)
        self.calls, self.events = [], []
        self.key, self.stored = SIDE[int(selector != 0)], stored
        self.put(STATE, 'QQQ', 2, ASSETS, 2)
        self.put(ASSETS + 32 + 24, 'IB', 0, 0)
        self.put(STATE + 0x50, 'Qq', 0, 0)
        self.put(STATE + 0xa8, 'QQQ', 0, 8, 0)
        h = self.hashes[self.key]
        bucket = h & 15
        self.put(STATE + 0x60, 'QQQQQQQQQ', 1, BOOK, 1, CTRL, 15, 13, 1, 31, 67)
        self.put(STATE + 0xf0, 'QQQQ', 4, TOTALS, 0, 1)
        self.put(TOTALS, 'Qq', 1, 97)
        self.mem.put_bytes(BOOK + 128, self.key)
        self.put(BOOK + 120, 'Q', h)
        group = bytearray([255] * 16)
        group[bucket] = h >> 57
        self.mem.put_bytes(CTRL, bytes(group * 2))
        self.put(CTRL - 8 * (bucket + 1), 'Q', 0)
        self.put(STATE + 0x128, 'QQQ', 0, 0, 0)
        self.put(STATE + 0x110, 'QQQ', 0, 0, 0)
        for j in range(2):
            selected = j == int(selector != 0)
            side = FILL + 0x120 * j
            self.put(side, 'IIq', tag if selected else 1, 0x1212, old if selected else 119)
            self.mem.put_bytes(side + 0xf8, SIDE[j])
        self.put(FILL + 0x240, 'QQQQ', 1, price, qty, added)
        # Logical keys 0, 1, 2. The first row wraps at capacity four.
        self.put(BOOK, 'QQQQQ', 4, ROWS, 3, 3, int(stored != 0))
        for j in range(3):
            self.put(ROWS + 72 * ((j + 3) % 4), 'QIIQqQQQQII', j, 0, 7, 0, stored if j == 1 else 0,
                     13, 14, 15, previous if j == 1 else 53, 33, 0)
        if fresh:
            self.put(BOOK, 'QQQQQ', 4, ROWS, 0, 0, 0)
            need(stored == previous == 0, "fresh row")
            self.mem.put_bytes(ROWS, bytes([0x5a]) * 72)
        before = self.mem.bytes_at(ROWS, 4 * 72)
        status = "ok" if tag == 1 else "skip"
        try:
            self.m.run(WRITER, {x.RDI: STATE, x.RSI: selector, x.RDX: FILL})
        except x.Panicked as err:
            status = str(err)
        want = [] if tag != 1 else ["touched"]
        if status == "ok":
            want += ["resize", "notify"] if fresh else ["resize"]
        need(self.calls == want, "hook order")
        if tag == 1 and not fail:
            need(self.read(STATE + 0x128, 8) == LEAF and self.read(LEAF + 0xe6, 2) == 1
                 and self.mem.bytes_at(LEAF + 8, 20) == self.key
                 and self.read(STATE + 0x138, 8) == 1, "touched insertion")
        else:
            need(self.read(STATE + 0x128, 8) == 0, "unexpected allocation")
        need(self.read(TOTALS + 8, 8) == 97 and self.read(BOOK + 32, 8) == int(stored != 0),
             "counters preserved")
        after = self.mem.bytes_at(ROWS, len(before))
        if fresh and tag == 1 and not fail:
            # With head 0, the empty deque inserts to the left and wraps to slot 3.
            head = self.read(BOOK + 16, 8)
            need(head == 3 and self.read(BOOK + 24, 8) == 1, "empty insertion")
            start = ROWS + head * 72
            need(self.read(start, 8) == 1 and self.read(start + 12, 4) == 3
                 and self.read(start + 24, 8) == self.read(start + 64, 4) == 0,
                 "fresh position layout")
            need(status == "ok" or self.read(start + 56, 8) == 0, "fresh panic value")
            need(before[:216] == after[:216], "outside inserted row")
            return status, self.read(start + 56, 8), ",".join(self.events) or "-"
        need(before[:56] == after[:56] and before[64:] == after[64:], "neighbor write")
        need(status == "ok" or after == before, "write before failure")
        return status, self.read(ROWS + 56, 8), ",".join(self.events) or "-"


def cases():
    for selector in (0, 1, 256, 0x101, 0xffffffff):
        for tag in (0, 2, 257, 0xffffffff):
            yield 0, selector, tag, 17, -7, 19, UMAX, 3, 900
        for old, qty in itertools.product((0, 1, -1, 5, -5, MAX, -MAX-1), (0, 1, 5, 7, MAX, MAX+1)):
            for price, added, previous in ((0, 10, 50), (1, 0, MAX), (3, 9, UMAX-1),
                                           (MAX-1, UMAX, 10), (MAX, 1, 0), (UMAX, UMAX, UMAX)):
                yield 0, selector, 1, old, -19 if old != -19 else 97, price, qty, added, previous
        for old, qty, price in itertools.product((0, 3, -3, MAX, -MAX-1), (1, 3, 4, MAX+1), (0, 17, UMAX)):
            yield 1, selector, 1, old, 0, price, qty, 6, 0
    yield 0, 1, 1, 9007199254740991, 0, 4, 9007199254740989, 2, 4503599627370495
    yield 0, 0, 1, -9007199254740991, 29, 4, 9007199254740989, 7, 4503599627370495


def generate(image):
    writer = Writer(image)
    stream = []
    counts, events = Counter(), Counter()
    for case in cases():
        outcome = writer.run(case)
        counts[outcome[0]] += 1
        events[outcome[2]] += 1
        stream.append(" ".join(map(str, (*case, *outcome))) + "\n")
    need(writer.run((0, 1, 1, 7, 23, 29, 3, 2, 11), fail=True) == ("allocation", 11, "-"),
         "allocation error")
    print("occupied and vacant cases", len(stream), dict(counts), "events", dict(events))
    for start in (WRITER, *REAL):
        _, end = image.exact_fde(start)
        print(hex(start), hex(end), sum(start <= pc < end for pc in writer.m.seen), "interpreted PCs")
    return "".join(stream).encode()


def controls(image):
    # Flip one operand or condition in memory only. Require the predicted
    # change in the observed result, not a decoder failure or a timeout.
    base = (0, 0, 1, 1, -19, 7, 1, 4, 97)
    reduce = (0, 1, 1, 3, -19, 7, 1, 4, 90)
    limit = (0, 0, 1, 0, -19, MAX-1, 1, 4, 97)
    trials = [
        (0x4487953, 0x85, 0x84, base, "gate"),
        (0x42035d4, 0x44, 0x45, reduce, ("ok", 120, "-")),
        (0x420361e, 0x58, 0x50, base, ("ok", 98, "-")),
        (0x420369c, 0x5e, 0x59, reduce, ("ok", 540, "-")),
        (0x42037d0, 0x76, 0x72, limit, ("product", 97, "-")),
        (0x42035b4, 0x50, 0x48, reduce, ("ok", 28, "-")),
    ]
    original = Writer(image)
    for va, old, new, inp, want in trials:
        need(image.blob[image.offset(va)] == old, "control opcode")
        clean = original.run(inp)
        mutant = Writer(image, {va: new})
        if want == "gate":
            try:
                mutant.run(inp)
            except ValueError as e:
                need(str(e) == "hook order" and not mutant.calls, "tag gate")
            else:
                raise ValueError("tag control survived")
        else:
            actual = mutant.run(inp)
            need(clean != want and actual == want, f"mutation {va:#x} {clean} {actual}")
        print("rejected", hex(va), f"{old:02x}->{new:02x}", clean, want)


if __name__ == "__main__":
    raw = generate(x.load_image())
    print("input and observed output", hashlib.sha256(raw).hexdigest())
