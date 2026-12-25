"""Interpretation of node #115's takeover step 0x2c300a0 (see README.md)."""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-i3916-backstop-takeover"))
import cases as state  # noqa: E402
from takeover import CH, MAX, OUT, PLAN, TREE, WHO, Takeover, Trap, signed, x  # noqa: E402

ENTRY = 0x2C300A0
CANCEL, DRAIN, FILL, LEDGER, CONTEXT = 0x23E33B0, 0x2419810, 0x276D4D0, 0x3FBB2A0, 0x421DC00
TIME = (0x1122334455667788, 0x99)


class Step(Takeover):
    """The takeover with what the exchange does around it. Five callees are recorded, not run."""

    def __init__(self, image, patches=None, entry=ENTRY, callees=(CANCEL, DRAIN, FILL, LEDGER), shift=0):
        super().__init__(image, patches)
        self.entry, self.shift = entry, shift
        for va, hook in zip((*callees, CONTEXT), (self.cancel, self.drain, self.fill, self.ledger, self.context)):
            self.slots[va] = self.calls[va] = hook

    # -- recorded callees -------------------------------------------------------------------------
    def context(self, m):
        # The id of the event context: 32 bytes made from exchange words, not from the takeover.
        assert (m.regs[x.RCX], m.regs[x.RDX], m.regs[x.RSI] & 255, m.regs[x.R8]) == (0xC1, 0xC2, 0x9A, 0), "context"
        self.memory.put_bytes(m.regs[x.RDI], b"\xC5" * 32)

    def tagged(self, at):
        return self.memory.bytes_at(at, 32) == (b"\xC5" if self.contexts else b"\0") * 32

    def pushed(self, at, count):
        """What a recorded callee adds to the caller's Vec of events."""
        assert [self.word(at), self.word(at + 8), self.word(at + 16)] == [0, 8, 0], "a new Vec of events"
        self.words(at, 0, 8, count)

    def cancel(self, m):
        book = m.regs[x.RDI] - self.books
        assert book % 0x120 == 0 and self.memory.bytes_at(m.regs[x.RSI], 20) == self.memory.bytes_at(WHO, 20)
        assert (m.regs[x.RDX], m.regs[x.RCX], m.regs[x.R9]) == (1, self.ex, 13), "cancel arguments"
        self.log.append(("cancel", self.dex * 10000 + book // 0x120))
        self.pushed(m.regs[x.R8], 1)

    def drain(self, m):
        assert (m.regs[x.RSI], m.regs[x.RDX]) == (self.dex, self.ex), "drain arguments"
        assert self.word(m.regs[x.RDI] + 16) == 1, "events"
        self.log.append(("drain",))

    def string(self, at):
        return self.memory.bytes_at(self.word(at + 8), self.word(at + 16)).decode()

    def ledger(self, m):
        users, at = m.regs[x.RSI], m.regs[x.R8]
        assert m.regs[x.RDI] == self.ex + (0x7C0 if self.shift else 0xB9B) and self.tagged(m.regs[x.RCX]), "ledger arguments"
        assert (self.word(m.regs[x.RDX]), self.memory.read(m.regs[x.RDX] + 8, 4)) == TIME, "time"
        assert self.word(users + 16) == 1 and self.word(at) == TREE + 10, "one account, kind 10"
        rows = self.word(at + 0x28)
        taken = []
        for i in range(self.word(at + 0x30)):
            row = rows + 32 * i
            taken.append((self.string(row), self.memory.read(row + 24, 8)))
        self.log.append(("ledger", self.memory.bytes_at(self.word(users + 8), 20), self.string(at + 8),
                         self.word(at + 0x38), self.word(at + 0x40), taken))

    def fill(self, m):
        at, ctx = m.regs[x.RSI], m.regs[x.RCX]
        assert (m.regs[x.RDI], m.regs[x.RDX], m.regs[x.R8]) == (CH, 1, 0), "fill arguments"
        assert self.memory.read(ctx, 1) == 1 and self.tagged(ctx + 1), "context"
        w = lambda offset: self.word(at + offset)  # noqa: E731
        for side in (0, 0x120):
            assert [w(side + o) for o in (0, 0x10, 0x20, 0x30, 0xB8)] == [1, 0, 0, 2, TREE], "side constants"
            assert self.memory.read(at + side + 0x10C, 1) == 0, "side constants"
        assert w(0xF0) == w(0x210) and w(0x260) == 0, "record constants"
        assert (w(0x268), self.memory.read(at + 0x270, 4)) == TIME, "time"
        who = [self.memory.bytes_at(at + side + 0xF8, 20) for side in (0, 0x120)]
        self.log.append(("fill", w(0xF0), who[0], signed(w(8)), who[1], signed(w(0x128)), w(0x240), w(0x248), w(0x250), w(0x258),
                         self.memory.read(at + 0x274, 1), m.regs[x.R9] & 0xFFFFFFFF))
        self.pushed(self.word(m.regs[x.RSP] + 8), 1)

    # -- the exchange -----------------------------------------------------------------------------
    def build(self, c):
        super().build(c)
        m, dex = self.memory, c["dex"]
        self.dex, self.log, self.contexts = dex, [], c["contexts"]
        ex = self.ex = self.take(0x5000)
        m.put_bytes(ex, bytes(0x5000))
        far = ex + self.shift
        self.words(ex, int(c["contexts"]), 0xC1)
        self.words(ex + 0x28, 0xC2)
        self.words(ex + 0x38, c["next_trade"], c["next_id"])
        self.words(ex + 0x60, TIME[0])
        m.write(ex + 0x68, 4, TIME[1])
        self.words(far + 0x7C8, CH - 0x510 * dex, dex + 1)
        m.write(far + 0xB9A, 1, 0x9A)
        if self.shift:
            # Only the copy 0x5570660 has this optional sink, for its call 0x50fc360. It is left out.
            self.words(ex + 0x11B0, TREE)
        n = len(c["metas"])
        rows = self.take(0x200 * (dex + 1))
        self.books = self.take(0x120 * max(1, n))
        m.put_bytes(rows, bytes(0x200 * (dex + 1)))
        self.words(rows + 0x200 * dex, n, self.books, n)
        self.words(far + 0x3AC8, rows, dex + 1)
        # Names of the assets, which the ledger row shows.
        metas = self.word(CH + 8)
        for i in range(n):
            name = b"A%d" % i
            at = self.take(8)
            m.put_bytes(at, name)
            self.words(metas + 32 * i, len(name), at, len(name))
            m.write(metas + 32 * i + 0x1D, 1, c["decimals"][i])

    def probe(self, c):
        self.build(c)
        self.seen = set()
        isolated = c["isolated"]
        args = {x.RDI: OUT, x.RSI: self.ex, x.RDX: WHO, x.RCX: c["dex"], x.R8: int(isolated is not None),
                x.R9: isolated if isolated is not None else 0}
        try:
            self.run(self.entry, args, (PLAN,))
        except Trap as trap:
            return dict(panic=str(trap), log=self.log, alerts=self.alerts)
        tag = self.memory.read(OUT, 2)
        if tag == 0x1A2:
            result = dict(numbers=[self.word(self.word(OUT + 16) + 8 * i) for i in range(self.word(OUT + 24))])
        elif tag == 0x21:
            result = dict(error=[tag, self.memory.bytes_at(OUT + 2, 20), self.word(OUT + 0x18), self.word(OUT + 0x20)])
        elif tag == 0x22:
            result = dict(error=[tag, self.word(OUT + 8)])
        else:
            result = dict(error=[tag])
        result.update(log=self.log, alerts=self.alerts, next_trade=self.word(self.ex + 0x38))
        return dict(result, after=dict(self.after(), next_id=self.word(self.ex + 0x40)))
