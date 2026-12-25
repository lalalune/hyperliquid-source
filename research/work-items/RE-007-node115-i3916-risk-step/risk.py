"""Interpretation of the first half of node #115's risk step 0x2bf2ed0 (see README.md)."""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for packet in ("RE-007-node115-i3916-adl-distribution", "RE-007-node115-i3916-takeover-step"):
    sys.path.insert(0, str(HERE.parent / packet))
from joined import TRACKER, Joined  # noqa: E402
import adl  # noqa: E402
import trading  # noqa: E402
from trading import CH, MAX, OUT, TREE, Step, Trap, signed, x  # noqa: E402,F401

MARKS, CLOCK = 0x447AB80, 0x5C842E0
DATE = 2026 << 13 | 100 << 4 | 0o12  # chrono's NaiveDate of day 100 of 2026
NOW = (DATE | 5000 << 32, 700_000_000)
# The records' time is checked by the two packets that this one builds on.
adl.TIME = trading.TIME = NOW
INPUT = x.HEAP_BASE + 0x1B00


# What differs between the copies: where the part begins and ends, the callees, and what is added to the
# exchange's offsets from +0x7c0 on. The last callee drops the unused input of a refused update.
Part = collections.namedtuple("Part", "entry end cancel drain fill refresh status drop shift")
MAIN = Part(0x2BF2ED0, 0x2BF3FAC, 0x23E33B0, 0x2419810, 0x276D4D0, 0x274F9D0, 0x2CEB900, 0x2CA6AE0, 0)
TWINS = (Part(0x54D57B0, 0x54D68F2, 0x58F43E0, 0x593A7A0, 0x5B02270, 0x5AEB8E0, 0x5644710, 0x5640E20, 0),
         Part(0x54CFA90, 0x54D0BDA, 0x58F49A0, 0x593B2F0, 0x5B02270, 0x5AEBAC0, 0x5644710, 0x5640E20, 0xB70))
ENTRY = MAIN.entry


class Done(Exception):
    pass


class Risk(Step, Joined):
    """0x2bf2ed0 up to 0x2bf3fac, or a copy. The scan, the copy of the prices, auto-deleveraging and its
    distributor are interpreted; the price refresh is replaced by the case's new marks."""

    def __init__(self, image, patches=None, part=MAIN):
        self.part = part
        # The ledger callee is not reached in this part.
        super().__init__(image, patches, part.entry, (part.cancel, part.drain, part.fill, trading.LEDGER), part.shift)
        for va, hook in ((MARKS, self.marks), (part.refresh, self.refresh), (part.status, self.status), (CLOCK, lambda _m: None)):
            self.slots[va] = self.calls[va] = hook

    # -- replaced callees -------------------------------------------------------------------------
    def marks(self, m):
        assert (m.regs[x.RSI], m.regs[x.RCX]) == (CH, self.rows), "price arguments"
        assert [self.word(m.regs[x.RDX] + 8 * i) for i in range(13)] == list(range(0x700, 0x70D)), "price input"
        self.words(m.regs[x.RDI], *range(0x800, 0x80D))
        self.log.append(("prices",))

    def status(self, m):
        assert self.word(m.regs[x.RSI]) == 0x800
        m.memory.put_bytes(m.regs[x.RDI], bytes(0x60))
        self.log.append(("status",))

    def refresh(self, m):
        assert (m.regs[x.RDI], m.regs[x.RSI] & 255, m.regs[x.R8]) == (CH, 0x9A, self.rows), "refresh arguments"
        assert self.word(m.regs[x.RCX]) == 0x800
        self.words(CH + 0x148, *self.fresh)
        self.log.append(("refresh",))

    def fill(self, m):
        at, ctx = m.regs[x.RSI], m.regs[x.RCX]
        assert (m.regs[x.RDI], m.regs[x.RDX], m.regs[x.R8]) == (CH, 1, 1), "fill arguments"
        assert self.memory.read(ctx, 1) == 1 and self.tagged(ctx + 1), "context"
        w = lambda offset: self.word(at + offset)  # noqa: E731
        self.log.append(("fill", w(0xF0), w(0x248), self.memory.read(at + 0x274, 1), m.regs[x.R9] & 0xFFFFFFFF))
        out = self.word(m.regs[x.RSP] + 8)
        assert [self.word(out), self.word(out + 8)] == [0, 8]
        self.words(out, 0, 8, self.word(out + 16) + 1)

    def cancel(self, m):
        book = m.regs[x.RDI] - self.books
        assert book % 0x120 == 0 and (m.regs[x.RDX], m.regs[x.RCX], m.regs[x.R9]) == (1, self.ex, 13), "cancel arguments"
        self.log.append(("cancel", self.dex * 10000 + book // 0x120, self.memory.bytes_at(m.regs[x.RSI], 20)))
        out = m.regs[x.R8]
        assert [self.word(out), self.word(out + 8)] == [0, 8]
        self.words(out, 0, 8, self.word(out + 16) + 1)

    def drain(self, m):
        assert (m.regs[x.RSI], m.regs[x.RDX]) == (self.dex, self.ex), "drain arguments"
        self.log.append(("drain", self.word(m.regs[x.RDI] + 16)))

    def distribute(self, m):
        assert (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RCX]) == (CH, 0, self.far + 0x7D8), "distributor arguments"
        self.collected.append(signed(m.regs[x.RDX]))

    def step(self, row):
        if row.va in (self.part.end, self.part.drop):
            raise Done
        if row.va == adl.ENTRY:
            assert self.regs[x.RSI] == CH and self.regs[x.RCX] == self.ex and self.regs[x.RDX] & 255 == 0x9A, "arguments"
            assert self.word(self.regs[x.RSP] + 16) == self.far + 0x41E8, "accounts closed at once"
            rows = self.word(self.regs[x.R8] + 8)
            self.traded = [signed(self.word(rows + 96 * i + 32)) for i in range(self.word(self.regs[x.R8] + 16))]
            self.log.append(("scan", self.read_set(self.regs[x.R9])))
        if row.op == "cvtsi2sd" and not self.encoding_rex(row) & 8:
            # The shared interpreter only has the 64-bit form.
            value = self.get(row.b, 4)
            self.last = row.va
            self.set_low(row.a[1], x.to_bits(float(value - (value >> 31 << 32))))
            return row.next
        return super().step(row)

    # -- the exchange -----------------------------------------------------------------------------
    def build(self, c):
        super().build(c)
        m, ex = self.memory, self.ex
        self.far = ex + self.shift
        self.rows = self.word(self.far + 0x3AC8) + 0x200 * self.dex
        m.put_bytes(self.far + 0x7D8, m.bytes_at(adl.PAYEE, TRACKER))
        m.put_bytes(adl.PAYEE, bytes(TRACKER))
        self.words(ex + 0x60, NOW[0])
        m.write(ex + 0x68, 4, NOW[1])
        self.words(self.far + 0xB70, c["liquidations"])
        self.tree_set(self.far + 0x41E8, sorted(c["immediate"]))
        # The marks before the step are the case's trade prices; the refresh brings the case's marks.
        self.fresh = [self.word(CH + 0x148 + 8 * i) for i in range(3)]
        rows = self.take(96 * max(1, len(c["prices"])))
        for i, px in enumerate(c["prices"]):
            self.words(rows + 96 * i, px ^ 0x5A5A, 0, 0, 0, px, 0, 0, 0, px ^ 0x3C3C, 0, 0, 0)
        self.words(CH + 0x148, len(c["prices"]), rows, len(c["prices"]))
        m.write(CH + 0x508, 1, c["enabled"])
        m.write(CH + 0x140, 1, c["scan_all"])
        self.words(CH + 0x378, TREE if c["dex"] == 0 else 0, 0, 8, 0, 0)
        for at, seconds in ((0x4F0, 0), (0x4FC, c["since"])):
            nanos = NOW[1] + 5000 * 10 ** 9 - seconds
            self.words(CH + at, DATE | nanos // 10 ** 9 << 32)
            m.write(CH + at + 8, 4, nanos % 10 ** 9)

    def probe(self, c):
        self.build(c)
        self.collected, self.traded, self.seen = [], None, set()
        m = self.memory
        self.words(adl.WORKER, 0, 0, adl.WORKER + 0x20)
        self.words(adl.WORKER + 0x20 + 0x208, 0)
        self.words(INPUT, *range(0x700, 0x70D))
        args = {x.RDI: OUT, x.RSI: self.ex, x.RDX: self.dex, x.RCX: INPUT, x.R8: c["quiet"]}
        try:
            self.run(self.entry, args)
        except Trap as trap:
            return dict(panic=str(trap), log=self.log)
        except Done:
            pass
        else:
            raise x.Halt("returned")
        return dict(log=self.log, collected=self.collected, payments=self.payments, fee_value=signed(self.word(self.far + 0x7D8 + 0x178)),
                    traded=self.traded, liquidations=self.word(self.far + 0xB70), next_trade=self.word(self.ex + 0x38), alerts=self.alerts,
                    early=self.memory.read(OUT, 2) == 0x7C and not self.log,
                    set_time=self.word(CH + 0x4FC) == NOW[0], after=self.after())
