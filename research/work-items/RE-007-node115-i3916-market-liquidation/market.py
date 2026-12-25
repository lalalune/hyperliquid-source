"""Interpretation of the market liquidations in node #115's risk step 0x2bf2ed0 (see README.md)."""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-i3916-risk-step"))
import risk  # noqa: E402
from joined import bits  # noqa: E402
from takeover import ROW  # noqa: E402
from risk import CH, DATE, NOW, OUT, TREE, Done, Risk, Trap, signed, x  # noqa: E402

SECOND = 10 ** 9
DAY = 86400 * SECOND
TIME_OF_DAY = 5000 * SECOND + NOW[1]
EPOCH = 0xF6401A  # chrono's 1970-01-01, the time in an account that was never touched
ACCOUNT_TIME = 0x68
# Reads of a lazy default account that only the copies make here.
CELL = 0x64FD9B0

# One of the three places. `begin`: just before the scan. `end`: after the loop, before the backstop part.
# The rest are the callees that are recorded, and the stack slots and registers that the skipped code before
# `begin` fills.
Copy = collections.namedtuple("Copy", "risk prologue begin end order build fill drain mode check hash entry own drop now allowed scanned candidates live")
MAIN = Copy(risk.MAIN, 0x2BF2F4B, 0x2BF58F1, 0x2BF6D66, 0x2BF8D70, 0x23E3F40, 0x276D4D0, 0x2419810, 0x2A8A770, 0x2C38BC0,
            0x2B6E540, 0x26F7EB0, 0x26F6FF0, 0x2C85AF0, 0x590, 0x838, 0x868, 0x130, dict(ex=x.RBP, dex=x.R12))
COPIES = (
    Copy(risk.TWINS[0], 0x54D5828, 0x54D86BC, 0x54D9866, 0x54DC210, 0x58F5450, 0x5B02270, 0x593A7A0, 0x4EF4480, 0x558B730,
         None, 0x4EF46D0, 0x582C0A0, 0x5622A70, 0x508, 0x9E8, 0xA18, 0x3A0, dict(dex=x.R13, frame=x.RBP)),
    Copy(risk.TWINS[1], 0x54CFB0B, 0x54D2A0E, 0x54D3BA6, 0x54DB9A0, 0x58F5840, 0x5B02270, 0x593B2F0, 0x4EF4480, 0x558B2E0,
         None, 0x4EF46D0, 0x582C0A0, 0x5622A70, 0x508, 0x9E8, 0xA18, 0x3B0, dict(ex=x.R13, dex=x.R12)),
)
COUNTERS = range(0xA0, 0xC8, 8)


def moment(since):
    """The time `since` nanoseconds before the step, as chrono stores it. None is 1970."""
    if since is None:
        return EPOCH, 0, 0
    days, nanos = divmod(TIME_OF_DAY - since, DAY)
    assert -90 < days < 90, "the day of the year must stay in 2026"
    return DATE + (days << 4), nanos // SECOND, nanos % SECOND


class Market(Risk):
    """The function's own prologue, then this part. The scan 0x4479a20, the margin 0x3beb980, the choice of the
    size in 0x2bf8d70 and the update of the times 0x447ebf0 are interpreted. The order itself (0x23e3f40 and
    0x276d4d0) and the check of borrow-lend accounts (0x2c38bc0) are replaced by what the case says."""

    def __init__(self, image, patches=None, copy=MAIN):
        self.copy = copy
        super().__init__(image, patches, copy.risk)
        self.memory.statics[CELL + 0x40] = 0
        hooks = [(copy.build, self.order), (copy.fill, self.filled), (copy.drain, self.drain), (copy.mode, self.mode),
                 (copy.check, self.check), (copy.entry, self.entry_of), (copy.own, self.record_of), (copy.drop, lambda _m: None)]
        if copy.hash:
            hooks.append((copy.hash, lambda m: m.regs.__setitem__(x.RAX, 0)))
        for va, hook in hooks:
            self.slots[va] = self.calls[va] = hook

    # -- replaced callees -------------------------------------------------------------------------
    def who(self, at):
        return self.memory.bytes_at(at, 20)

    def order(self, m):
        out, r = m.regs[x.RDI], m.regs
        book = r[x.RSI] - self.books
        assert book % 0x120 == 0 and r[x.R9] == self.ex, "order arguments"
        events = self.word(r[x.RSP] + 8)
        assert [self.word(events + 8 * i) for i in range(3)] == [0, 8, 0], "a new Vec of events"
        share = self.c["fills"][self.orders % len(self.c["fills"])]
        self.orders += 1
        user, asset, sell, size = self.who(r[x.RDX]), self.dex * 10000 + book // 0x120, r[x.RCX] & 255, r[x.R8]
        self.log.append(("order", user, asset, sell, size))
        self.words(events, 0, 8, 1)
        if share < 0:
            return self.words(out, TREE, TREE + 10, 0)
        self.pending = user, asset, sell, size * share // 100
        self.words(out, 1, self.take(0x278), 1)

    def filled(self, m):
        r = m.regs
        assert (r[x.RDI], r[x.RDX], r[x.R8], r[x.R9] & 0xFFFFFFFF) == (CH, 1, 1, 0x60006), "fill arguments"
        assert self.memory.read(r[x.RCX], 1) == 1 and self.tagged(r[x.RCX] + 1), "context"
        user, asset, sell, size = self.pending
        at = self.account(user)
        value = next(p for a, p in self.l1map(at, 64) if a == asset)
        change = -size if sell else size
        cash = -change * self.c["marks"][asset % 10000]
        # The case's stand-in for a fill at the mark price.
        held = signed(self.word(value + 0x10))
        self.words(value + 0x10, held + change)
        if held and held + change == 0:
            self.words(at + 0x20, self.word(at + 0x20) - 1)  # the number of positions with a size
        money = value + 8 if self.memory.read(value, 4) & 1 else at + 0x48
        self.words(money, signed(self.word(money)) + cash)

    def account(self, user):
        rows = self.word(CH + 0x68)
        return next(at for at in (rows + ROW * i for i in range(self.word(CH + 0x70))) if self.who(at + 0x80) == user)

    def mode(self, m):
        user = self.who(m.regs[x.RSI])
        at = self.take(0x40)
        m.memory.put_bytes(at, bytes(0x40))
        m.memory.write(at + 0x3C, 1, self.c["modes"].get(user, 0))
        m.regs[x.RAX] = at

    def check(self, m):
        r, user = m.regs, self.who(m.regs[x.RDX])
        assert (r[x.RSI], r[x.R8]) == (self.ex, self.c["quote"]), "check arguments"
        kind, tokens, refused = self.c["checks"].get(user, (0, None, 0))
        self.log.append(("check", user, r[x.RCX] & 0xFFFFFFFF))
        if paid := self.c["paid"].get(user):
            # The case's stand-in for what the check brings in: cash for the cross account.
            at = self.account(user) + 0x48
            self.words(at, signed(self.word(at)) + paid)
        out = r[x.RDI]
        m.memory.put_bytes(out, bytes(0x40))
        if kind < 2:
            return self.words(out, TREE + 1 + kind)
        if tokens is None:
            self.words(out, TREE)
        else:
            at = self.take(8 * max(1, len(tokens)))
            self.words(at, *tokens)
            self.words(out, len(tokens), at, len(tokens))
        m.memory.write(out + 0x18, 1, refused)

    def entry_of(self, m):
        r = m.regs
        # The main function hashes by itself and passes (out, map, hash, user); the copies pass (out, map, user).
        self.counted = self.who(r[x.RCX] if self.copy.hash else r[x.RDX])
        assert r[x.RSI] == self.far + 0x9B0, "counters by account"

    def record_of(self, m):
        if self.counted not in self.counters:
            at = self.counters[self.counted] = self.take(0x100)
            m.memory.put_bytes(at, bytes(0x100))
        m.regs[x.RAX] = self.counters[self.counted]

    # -- entry and exit ---------------------------------------------------------------------------
    def step(self, row):
        c = self.copy
        if row.va == c.prologue:
            sp = self.regs[x.RSP]
            for name, reg in c.live.items():
                self.regs[reg] = dict(ex=self.ex, dex=self.dex, frame=sp + 0x730)[name]
            if c is COPIES[1]:
                self.words(sp + 0x20, self.ex)
            self.words(sp + c.now, self.ex + 0x60)
            self.words(sp + c.allowed, self.far + 0x41E8)
            self.tree_set(sp + c.scanned, sorted(self.c["scanned"]))
            self.last = row.va
            return c.begin
        if row.va == c.end:
            self.found = self.read_set(self.regs[x.RSP] + c.candidates)
            raise Done
        if row.va == c.order:
            r = self.regs
            assert r[x.RDI] == self.ex, "order arguments"
            self.log.append(("close", self.who(r[x.RSI]), r[x.RDX], signed(r[x.R8])))
        return super().step(row)

    # -- the exchange -----------------------------------------------------------------------------
    def build(self, c):
        self.c = c
        super().build(c)
        m = self.memory
        self.words(CH + 0x148, *self.fresh)
        self.words(CH + 0x378, TREE if c["dex"] == 0 else 0, 0, 8, 0, 0)
        self.words(CH + 0x58, c["quote"])
        self.words(self.far + 0x37E0, int(c["cooldown"] is not None), bits(c["cooldown"] or 0.0))
        m.write(self.far + 0xB9A, 1, 2 if c["testnet"] else 0x9A)
        m.write(self.ex + 0x7B8, 1, c["skip"][0])
        m.write(self.ex + 0x7B9, 1, c["skip"][1])
        m.write(self.ex + 0x7BC, 1, 1)
        self.flat(self.ex + 0x6C8, {token: bytes(0xB0) for token in c["reserves"]}, 0xB8)
        self.tree_set(self.far + 0xB78, c["refused"])
        self.words(self.far + 0xB18, *c["counts"])
        for user in c["accounts"]:
            date, seconds, nanos = moment(c["last"].get(user))
            at = self.account(user) + ACCOUNT_TIME
            self.words(at, date | seconds << 32)
            m.write(at + 8, 4, nanos)
        self.words(risk.adl.WORKER, 0, 0, risk.adl.WORKER + 0x20)
        self.words(risk.adl.WORKER + 0x20 + 0x208, 0)
        self.orders, self.counters, self.found = 0, {}, None

    def context(self, m):
        assert m.regs[x.RSI] & 255 == (2 if self.c["testnet"] else 0x9A), "network"
        self.memory.put_bytes(m.regs[x.RDI], b"\xC5" * 32)

    def probe(self, c):
        self.build(c)
        self.seen = set()
        args = {x.RDI: OUT, x.RSI: self.ex, x.RDX: self.dex, x.RCX: risk.INPUT, x.R8: 0}
        try:
            self.run(self.entry, args)
        except Trap as trap:
            return dict(panic=str(trap), log=self.log)
        except Done:
            pass
        else:
            raise x.Halt("returned")
        touched = []
        for user in c["accounts"]:
            at = self.account(user) + ACCOUNT_TIME
            now = self.word(at), self.memory.read(at + 8, 4)
            if now == (NOW[0], NOW[1]) and c["last"].get(user) != 0:
                touched.append(user)
            else:
                date, seconds, nanos = moment(c["last"].get(user))
                assert now == (date | seconds << 32, nanos), "time of an account"
        counters = {user: [self.word(at + i) for i in COUNTERS] for user, at in self.counters.items()}
        return dict(log=self.log, candidates=self.found, touched=sorted(touched), counters=counters, alerts=self.alerts,
                    counts=[self.word(self.far + 0xB18 + 8 * i) for i in range(5)], enabled=self.memory.read(self.ex + 0x7BC, 1),
                    refused=self.read_set(self.far + 0xB78), after=self.after())
