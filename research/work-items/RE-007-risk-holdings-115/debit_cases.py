"""Drive the #115 isolated debit and the downstream resize in the static interpreter."""
from collections import Counter
import itertools
import struct
import sys

sys.path.insert(0, "tools")
import x86_115 as x

START, ENTRY, SEARCH = 0x4204b80, 0x3cd25c0, 0x455cb20
RESIZE, TOTAL, DEFAULT, LOOKUP = 0x4206f70, 0x3ccaf90, 0x3f15db0, 0x45547e0
META, TIER, INSERT = 0x420adb0, 0x3c43150, 0x4546900
NOTIFY, NOTICE_LOOKUP, SHIFT = 0x44831a0, 0x4717860, 0x45729b0
REAL = (ENTRY, SEARCH, RESIZE, TOTAL, DEFAULT, LOOKUP, META, TIER, INSERT, NOTIFY, NOTICE_LOOKUP, SHIFT)
META_BASE, BOOK, ROWS, OTHER, TOTALS, CTX, AMOUNT, SINK, ASSETS = (
    x.HEAP_BASE + n * 0x400 for n in range(9)
)
MAX, MIN, MASK = 2**63 - 1, -2**63, 2**64 - 1
KEY = bytes(range(1, 21))


def need(test, message):
    if not test:
        raise ValueError(message)


class Debit(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset(REAL)
        self.slots.update({0x1680e60: self.failure, 0x1680c10: self.failure,
                           0x1680c30: self.failure, 0x4524e40: self.event})
        rel = image.relative()
        self.memory.statics.update({a: b for a, b in rel.items() if 0x64df000 <= a < 0x64f0000})
        # Empty built-in table zero after initialization.
        need(rel[0x64fb8f0] == 0x38dfb50, "initializer")
        self.memory.statics[0x64fd8f0] = 0
        for j, w in enumerate((0, 8, 0, 0)):
            self.memory.statics[0x64fb8f0 + 8*j] = w

    def args(self):
        return tuple(self.regs[i] for i in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9))

    def step(self, row):
        if row.va == RESIZE:
            n = self.size & MASK
            need(self.args() == (1, n, n, BOOK + 32, self.other, CTX), "resize arguments")
            self.trace.append("resize")
        elif row.va == NOTIFY:
            sink, address, asset, divisor = self.args()[:4]
            need(self.memory.bytes_at(address, 20) == KEY and (sink, asset, divisor) == (SINK, 1, 3),
                 "notification arguments")
            self.trace.append("notify")
        return super().step(row)

    def failure(self, m):
        a, b, c, d, e, _ = self.args()
        if a == 0x64768a8:
            raise x.Panicked("asset")
        if (a, b, c) == (0x7c89f5, 40, 0x6483ef8):
            raise x.Panicked("tag")
        need((a, b, d, e) == (0x7c95fa, 43, 0x6484120, 0x6482758), "resize failure")
        raise x.Panicked("size")

    def event(self, m):
        need(self.args()[:2] == (0, 0x6483e50), "overflow record")
        self.trace.append("event")

    def case(self, balance, debit, size=-4, mode=1, fresh=False, totals=True, sink=True, meta=0):
        mem = self.memory
        mem.reset(0x2400)
        self.trace = []
        self.size = size
        self.other = OTHER if totals else 0

        def put(address, fmt, *values):
            mem.put_bytes(address, struct.pack('<' + fmt, *values))

        put(CTX, '20s4xQ', KEY, SINK if sink else 0)
        put(SINK, 'QQQ', 0, 8, 0)
        put(OTHER, 'QQQQ', 4, TOTALS, 0, 1)
        put(TOTALS, 'Qq', 1, 97)
        put(AMOUNT, 'q', debit)
        put(META_BASE, 'QQQ', 2, ASSETS, 2 if meta else 0)
        put(META_BASE + 0x50, 'QQ', 0, 0)
        put(ASSETS + 32 + 24, 'IB', 0, mode & 255)
        count = int(size != 0)
        if fresh:
            need(size == balance == 0, "new row")
            put(BOOK, 'QQQQQ', 4, ROWS, 0, 0, 0)
        else:
            # Keys 0, 1, 2 in a wrapped deque. Neither neighbor should change.
            put(BOOK, 'QQQQQ', 4, ROWS, 3, 3, count)
            for i in range(3):
                put(ROWS + 72*((3+i) % 4), 'QIIqqQQQQII', i, mode, 7, balance,
                    size if i == 1 else 0, 32, 50, 11, 2, 3, 0)
        before = mem.bytes_at(ROWS, 288)
        status = "ok"
        try:
            self.run(START, dict(zip((x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9),
                                     (BOOK, 1, META_BASE, self.other, CTX, AMOUNT), strict=True)))
        except x.Panicked as err:
            status = str(err)
        need(mem.read(TOTALS+8, 8) == 97 and mem.read(BOOK+32, 8) == count, "counters")
        after = mem.bytes_at(ROWS, 288)
        if fresh and status == "asset":
            need(mem.read(BOOK+24, 8) == 0 and before == after, "asset miss")
            return status, 0, ()
        at = 216 if fresh else 0
        if fresh:
            need(mem.read(BOOK+16, 8) == 3 and mem.read(BOOK+24, 8) == 1, "insert")
            need(before[:at] == after[:at] and struct.unpack_from('<QII', after, at) ==
                 (1, int(mode != 0), 3), "inserted row")
            need(mem.read(ROWS+at+24, 8) == 0, "new size")
        else:
            need(before[:16] == after[:16] and before[24:] == after[24:], "adjacent write")
        # A cross row has no initialized isolated balance.
        got = 0 if fresh and status == "tag" else struct.unpack_from('<q', after, at+16)[0]
        return status, got, tuple(self.trace)


def check(image):
    debit = Debit(image)
    rows = []
    stats = Counter()
    for x0, y in itertools.product((MIN, -70, -1, 0, 1, 70, MAX), (MIN, -77, -1, 0, 1, 77, MAX)):
        for size, totals in ((-4, True), (0, True), (MIN, True), (MIN, False)):
            status, got, trace = debit.case(x0, y, size, totals=totals)
            need(status == ("size" if size == MIN and totals else "ok"), "failure order")
            need(got == max(MIN, min(MAX, x0-y)), "saturation")
            need(trace == (("event", "resize") if got != x0-y else ("resize",)), "reporting order")
            stats[status, trace] += 1
            rows.append(f"{x0} {y} {size} {int(totals)} {status} {got} {int(got != x0-y)}\n")
    for mode in (0, 2, 257, 0xffffffff):
        need(debit.case(7, 3, mode=mode) == ("tag", 7, ()), "occupied dword gate")
    for mode in (0, 1, 2):
        for sink in (False, True):
            for meta in (0, 1):
                expected = ("asset", 0, ()) if not meta else ("tag", 0, ()) if not mode else (
                    "ok", -7, ("resize", "notify") if sink else ("resize",))
                need(debit.case(0, 7, 0, mode, True, sink=sink, meta=meta) == expected, "vacant path")
    print("debit target", len(rows), "signed cases", dict(stats), "4 rejected tags, 12 vacant paths")
    for va in (START, *REAL):
        _, end = image.exact_fde(va)
        print(hex(va), hex(end), sum(va <= pc < end for pc in debit.seen), "interpreted PCs")
    return "".join(rows).encode()


def controls(image):
    baseline = Debit(image)
    trials = (
        (0x4204dd3, 0x83, 0x80, (7, 3, -4, 257), ('ok', 4, ('resize',))),
        (0x4204de8, 0x29, 0x01, (7, 3), ('ok', 10, ('resize',))),
        (0x4204deb, 0x80, 0x81, (MIN, 1), ('ok', MAX, ('resize',))),
        (0x4204de3, 0x08, 0x10, (7, 3, MIN), ('size', MIN, ('event', 'resize'))),
    )
    for pc, before, after, args, predicted in trials:
        need(image.blob[image.offset(pc)] == before, "edit anchor")
        normal = baseline.case(*args)
        actual = Debit(image, {pc: after}).case(*args)
        need(actual != normal and actual == predicted, f"debit edit at {pc:#x} {actual}")
        print("rejected", hex(pc), hex(before), hex(after), normal, actual)
