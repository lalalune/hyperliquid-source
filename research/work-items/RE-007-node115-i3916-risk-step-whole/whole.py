"""Interpretation of node #115's whole risk step 0x2bf2ed0, from its first instruction to its return (see README.md)."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-i3916-market-liquidation"))
import market  # noqa: E402
import risk  # noqa: E402
import trading  # noqa: E402
from backstop import MAIN as LEG, dex_address  # noqa: E402
from joined import bits  # noqa: E402
from market import MAIN, Market  # noqa: E402
from risk import CH, DATE, NOW, OUT, TREE, Risk, Trap, signed, x  # noqa: E402

ENTRY = risk.MAIN.entry
# Between auto-deleveraging and the market liquidations: the middles of the books, what is sampled from them,
# the stored orders that the new marks trigger, and the TWAPs.
MIDDLES, MIDDLE, RANGE, HISTORY, SAMPLES = 0x37BF540, 0x38D26A0, 0x3D73330, 0x38B7320, 0x447F950
SCAN, TWAPS = 0x23FDB60, 0x2D331A0
# An order that the scan found: its activation, the class of its owner, and the transfers around it.
ACTIVATE, FIND, GATHER, TRANSFER, RELEASE = 0x23E0EF0, 0x26FE6D0, 0x2A88AF0, 0x2A83EF0, 0x2A88380
DEPTH = 7  # exchange +0x58 before the step
# After the backstop: 0x276e270 prepares each sale of the DEX's own account, 0x2c3c2b0 is the order call.
SALE, SUBMIT, DROP_REPLY, DROP_ERROR = 0x276E270, 0x2C3C2B0, 0x2775DB0, 0x277E390
PLACED = 0x643B1D0


def nothing(_machine):
    pass


class Whole(Market):
    """Every part of the step in one call. The parts of the earlier packets run with the callees that those packets
    interpret; what they replaced is replaced here in the same way, and the calls are kept in one list."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for va, hook in ((MIDDLES, nothing), (MIDDLE, self.middle), (RANGE, self.empty_vec), (HISTORY, self.history),
                         (SAMPLES, self.samples), (SCAN, self.scan), (ACTIVATE, self.activate), (FIND, self.find),
                         (GATHER, self.gather), (TRANSFER, self.transfer), (RELEASE, self.release), (0x2AAE850, nothing), (0x2C94F00, nothing),
                         (TWAPS, self.twaps), (SUBMIT, self.submit),
                         (DROP_REPLY, nothing), (DROP_ERROR, nothing), (trading.LEDGER, self.ledger)):
            self.slots[va] = self.calls[va] = hook

    # -- replaced callees -------------------------------------------------------------------------
    def middle(self, m):
        m.regs[x.RAX] = 0x900 + (m.regs[x.RDI] - self.books) // 0x120

    def empty_vec(self, m):
        self.words(m.regs[x.RDI], 0, 8, 0)

    def now(self, at):
        return (self.word(at), self.memory.read(at + 8, 4)) == NOW

    def history(self, m):
        r = m.regs
        assert (r[x.RDI], r[x.RCX], r[x.R8]) == (CH + 0x1F8, CH + 0x4C8, CH) and self.now(r[x.RSI]), "history arguments"
        self.log.append(("history",))

    def samples(self, m):
        r = m.regs
        assert r[x.RDI] == CH and self.now(r[x.RSI]), "sample arguments"
        rows, n = self.word(r[x.RDX] + 8), self.word(r[x.RDX] + 16)
        expected = [(self.dex * 10000 + i, 0x900 + i) for i in range(len(self.c["metas"]))]
        assert [(self.word(rows + 16 * i), self.word(rows + 16 * i + 8)) for i in range(n)] == expected, "middles"
        self.log.append(("samples",))

    def scan(self, m):
        out, book = m.regs[x.RDI], m.regs[x.RSI] - self.books
        assert book % 0x120 == 0 and m.regs[x.RDX] == self.ex, "scan arguments"
        local = book // 0x120
        self.log.append(("scan-book", self.dex * 10000 + local))
        if local not in self.c["triggers"]:
            return self.words(out, TREE)
        mid, orders = self.c["triggers"][local]
        at = self.take(32 * max(1, len(orders)))
        for i, (user, oid, *_) in enumerate(orders):
            self.words(at + 32 * i, oid)
            m.memory.put_bytes(at + 32 * i + 8, user + bytes(4))
        self.words(out, len(orders), at, len(orders), mid, self.c["marks"][local], self.dex * 10000 + local)

    def find(self, m):
        assert m.regs[x.RDI] == self.ex + 0x980, "map of classes"
        user = self.who(self.word(m.regs[x.RDX]))
        users = sorted(self.c["modes"])
        if user not in users:
            m.regs[x.RAX] = 0
            return
        at = self.take(16)
        self.words(at, users.index(user))
        m.regs[x.RAX] = at + 8

    def activate(self, m):
        r, out = m.regs, m.regs[x.RDI]
        book = r[x.RSI] - self.books
        assert book % 0x120 == 0 and r[x.R9] == self.ex and self.word(self.ex + 0x58) == DEPTH + 1, "activation arguments"
        local, oid, user = book // 0x120, self.word(r[x.RDX]), self.who(r[x.RDX] + 8)
        mid, orders = self.c["triggers"][local]
        assert (r[x.RCX], r[x.R8]) == (self.c["marks"][local], mid), "prices"
        kind, change, clears = next(o[2:] for o in orders if o[:2] == (user, oid))
        self.log.append(("activate", self.dex * 10000 + local, user, oid))
        events = self.word(r[x.RSP] + 8)
        assert [self.word(events + 8 * i) for i in range(3)] == [0, 8, 0], "a new Vec of events"
        self.words(events, 0, 8, 1)
        if clears:
            m.memory.write(self.ex + 0x42AF, 1, 0)
        m.memory.put_bytes(out, bytes(0x58))
        if kind > 1:
            return self.words(out, TREE + kind - 2)
        # Executed, with one fill or none, and nothing in the queue behind the fills.
        rows = self.take(0x278)
        m.memory.put_bytes(rows, bytes(0x278))
        self.words(rows + 0x30, 2)
        self.words(rows + 0x150, 2)
        self.executed[rows] = self.dex * 10000 + local, user, change
        self.words(out, kind, rows, kind, 0, 8, 0, 0)

    def settle(self, m):
        r = m.regs
        asset, user, change = self.executed.pop(r[x.RSI])
        assert r[x.RDI] == CH and self.memory.read(r[x.RCX], 1) == 1 and self.tagged(r[x.RCX] + 1), "settlement arguments"
        self.log.append(("settle", asset, r[x.RDX]))
        out = self.word(r[x.RSP] + 8)
        assert [self.word(out), self.word(out + 8)] == [0, 8]
        self.words(out, 0, 8, self.word(out + 16) + r[x.RDX])
        if r[x.RDX] and user in self.c["accounts"]:
            at = self.account(user)
            value = next((p for a, p in self.l1map(at, 64) if a == asset), None)
            if value is None:
                return
            held = signed(self.word(value + 0x10))
            self.words(value + 0x10, held + change)
            self.words(at + 0x20, self.word(at + 0x20) + bool(held + change) - bool(held))
            money = value + 8 if self.memory.read(value, 4) & 1 else at + 0x48
            self.words(money, signed(self.word(money)) - change * self.c["marks"][asset % 10000])

    def pay(self, user, amount):
        if user in self.c["accounts"]:
            at = self.account(user) + 0x48
            self.words(at, signed(self.word(at)) + amount)

    def gather(self, m):
        r = m.regs
        assert (r[x.RDI], r[x.RCX] & 0xFFFFFFFF, r[x.R8], self.word(r[x.R9])) == (self.ex, 1, self.dex, 2), "gather arguments"
        user = self.who(r[x.RSI])
        self.log.append(("gather", user, r[x.RDX], self.memory.read(r[x.RSP] + 8, 4)))
        self.pay(user, 1000)

    def release(self, m):
        r = m.regs
        assert (r[x.RDI], r[x.RCX] & 0xFFFFFFFF, r[x.R8], r[x.R9]) == (self.ex, 1, self.dex, 0x644D840), "release arguments"
        user = self.who(r[x.RSI])
        self.log.append(("release", user, r[x.RDX]))
        self.pay(user, -400)

    def transfer(self, m):
        r, stack = m.regs, [self.word(m.regs[x.RSP] + 8 * i) for i in (1, 2, 3)]
        assert r[x.RSI] == self.ex and stack[2] == 0 and r[x.R8] in (0, 1) and stack[0] in (0, 1), "transfer arguments"
        user, ends = self.who(r[x.RDX]), [r[x.R9] if r[x.R8] else None, stack[1] if stack[0] else None]
        self.log.append(("transfer", user, r[x.RCX], *ends))
        self.pay(user, 700 if ends[1] == self.dex else -300)
        # Every third one fails, which makes no difference.
        self.transfers += 1
        m.memory.write(r[x.RDI], 2, 0x1A2 if self.transfers % 3 else 0x21)

    def twaps(self, m):
        r = m.regs
        assert (r[x.RDI], r[x.RDX], r[x.RCX]) == (self.rows + 0x188, self.rows, self.ex) and self.now(r[x.RSI]), "TWAP arguments"
        assert [self.word(r[x.R8] + 8 * i) for i in range(3)] == [0, 8, 0]
        self.log.append(("twaps",))

    def submit(self, m):
        r, sp = m.regs, m.regs[x.RSP]
        assert (r[x.RSI], r[x.RCX], r[x.R8]) == (self.ex, 0, self.dex) and self.word(sp + 16) == PLACED, "order call"
        at = self.word(sp + 8)
        w = lambda offset: self.word(at + offset)  # noqa: E731
        assert (w(0), w(0x10), w(0x48)) == (1, 1, TREE) and self.memory.read(at + 0x32, 1) == 0, "one order"
        assert self.word(r[x.R9]) == 2 and self.word(self.word(at + 0xA8)) == w(0x28), "asset"
        self.log.append(("sale", self.who(r[x.RDX]), w(0x28), self.memory.read(at + 0x30, 1), w(0x20), w(8),
                         self.memory.read(at + 0x19, 1), self.memory.read(at + 0x31, 1)))
        self.words(r[x.RDI], 0x1A2)

    def fill(self, m):
        # One function receives the fills of all parts.
        if m.regs[x.R8] == 0:
            trading.Step.fill(self, m)
        elif m.regs[x.R9] & 0xFFFFFFFF == 0:
            self.settle(m)
        else:
            Risk.fill(self, m)

    def filled(self, m):
        if m.regs[x.R8] == 1 and m.regs[x.R9] & 0xFFFFFFFF == 0x60006:
            Market.filled(self, m)
        else:
            self.fill(m)

    # -- entry and exit ---------------------------------------------------------------------------
    def step(self, row):
        r = self.regs
        if row.va in (MAIN.prologue, MAIN.end, LEG.begin, risk.MAIN.drop):
            # The earlier packets begin and end here. The whole call goes on.
            if row.va == MAIN.end:
                self.log.append(("candidates", self.read_set(r[x.RSP] + MAIN.candidates)))
            self.last = row.va
            return x.Machine.step(self, row)
        if row.va == risk.MAIN.end:
            self.log.append(("deleveraged",))
            self.last = row.va
            return x.Machine.step(self, row)
        if row.va == LEG.takeover:
            plan, address = self.word(r[x.RSP] + 8), dex_address(self.dex)
            assert (r[x.RSI], r[x.RCX]) == (self.ex, self.dex) and r[x.R8] in (0, 1), "takeover arguments"
            assert self.word(plan + 16) == 1 and self.memory.bytes_at(self.word(plan + 8), 20) == address, "one liquidator"
            self.log.append(("takeover", self.who(r[x.RDX]), r[x.R9] if r[x.R8] else None))
        if row.va == LEG.returned:
            self.log.append(("status", self.memory.read(r[x.RSP] + LEG.result, 2)))
        return super().step(row)

    # -- the exchange -----------------------------------------------------------------------------
    def build(self, c):
        super().build(c)
        m = self.memory
        # The marks before the step; the refresh brings the case's marks.
        rows = self.take(96 * max(1, len(c["prices"])))
        for i, px in enumerate(c["prices"]):
            self.words(rows + 96 * i, px ^ 0x5A5A, 0, 0, 0, px, 0, 0, 0, px ^ 0x3C3C, 0, 0, 0)
        self.words(CH + 0x148, len(c["prices"]), rows, len(c["prices"]))
        self.words(CH + 0x408, TREE + int(c["scales"]))
        for i in range(len(c["metas"])):
            self.words(self.books + 0x120 * i + 0x110, self.dex * 10000 + i)
        nanos = NOW[1] + 5000 * 10 ** 9 - c["since_any"]
        self.words(CH + 0x4F0, DATE | nanos // 10 ** 9 << 32)
        m.write(CH + 0x4F8, 4, nanos % 10 ** 9)
        self.words(self.far + 0x3830, int(c["half_life"] is not None), bits(c["half_life"] or 0.0), bits(c["slippage"]), 0)
        m.write(self.far + 0x3850, 1, c["mode_byte"])
        self.executed, self.transfers = {}, 0
        self.words(self.ex + 0x58, DEPTH)
        m.write(self.ex + 0x42AF, 1, c["abstraction"])
        self.words(self.far + 0xAA8, c["accepted"])
        users = sorted(c["modes"])
        rows = self.take(0x60 * max(1, len(users)))
        for i, user in enumerate(users):
            m.put_bytes(rows + 0x60 * i, bytes(0x60))
            m.write(rows + 0x60 * i + 0x44, 1, c["modes"][user])
            m.put_bytes(rows + 0x60 * i + 0x48, user)
        self.words(self.ex + 0x970, rows, len(users))

    def probe(self, c):
        self.build(c)
        self.collected, self.traded, self.seen = [], None, set()
        self.words(risk.INPUT, *range(0x700, 0x70D))
        args = {x.RDI: OUT, x.RSI: self.ex, x.RDX: self.dex, x.RCX: risk.INPUT, x.R8: c["quiet"]}
        try:
            self.run(self.entry, args)
        except Trap as trap:
            return dict(panic=str(trap), log=self.log)
        tag = self.memory.read(OUT, 2)
        if tag == 0x7C:
            assert not self.log and self.after() is not None, "refused at once"
            return dict(early=True, log=[])
        assert tag == 0x1A2 and [self.word(OUT + 8 * i) for i in (1, 2, 3)] == [0x80A, 0x80B, 0x80C], "result"
        assert (self.word(CH + 0x4F0), self.memory.read(CH + 0x4F8, 4)) == NOW, "time of any update"
        assert ((self.word(CH + 0x4FC), self.memory.read(CH + 0x504, 4)) == NOW) == (not c["quiet"] or c["since"] == 0), "time of the update"
        assert self.word(self.ex + 0x58) == DEPTH and not self.executed, "every executed order is settled"
        accepted = {user: self.word(at + 0x30) for user, at in self.counters.items() if self.word(at + 0x30)}
        # An account that is only in the map because of its triggered orders has no other counts.
        self.counters = {user: at for user, at in self.counters.items() if user not in accepted or any(self.word(at + i) for i in market.COUNTERS)}
        touched = []
        for user in c["accounts"]:
            at = self.account(user) + market.ACCOUNT_TIME
            if (self.word(at), self.memory.read(at + 8, 4)) == NOW and c["last"].get(user) != 0:
                touched.append(user)
        counters = {user: [self.word(at + i) for i in market.COUNTERS] for user, at in self.counters.items()}
        return dict(early=False, log=self.log, collected=self.collected, payments=self.payments,
                    fee_value=signed(self.word(self.far + 0x7D8 + 0x178)), liquidations=self.word(self.far + 0xB70),
                    next_trade=self.word(self.ex + 0x38), touched=sorted(touched), counters=counters, accepted=[self.word(self.far + 0xAA8), accepted], alerts=self.alerts,
                    counts=[self.word(self.far + 0xB18 + 8 * i) for i in range(5)], enabled=self.memory.read(self.ex + 0x7BC, 1),
                    refused=self.read_set(self.far + 0xB78), after=dict(self.after(), next_id=self.word(self.ex + 0x40)))
