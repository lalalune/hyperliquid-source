"""Whole-call interpretation of node #115's auto-deleveraging 0x446c200 (see README.md)."""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-i3916-backstop-takeover"))
import cases as state  # noqa: E402
from takeover import CH, OUT, TREE, Takeover, Trap, signed, x  # noqa: E402

ENTRY = 0x446C200
WORKER = x.HEAP_BASE + 0x100
CONTEXT = x.HEAP_BASE + 0x1C00
IMMEDIATE = x.HEAP_BASE + 0x1D00
ACCOUNTS = x.HEAP_BASE + 0x1D40
PRICES = x.HEAP_BASE + 0x400
PAYEE = x.HEAP_BASE + 0x1E00
TIME = (0x1122334455667788, 0x99)
DISTRIBUTE = 0x4479590


class Adl(Takeover):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        # rayon outside a pool: no current worker, and a registry with no threads, so nothing is split.
        self.calls[0x5BBD780] = self.slots[0x5BBD780] = lambda m: m.regs.__setitem__(x.RAX, WORKER)
        self.slots[0x5BBC210] = lambda m: m.regs.__setitem__(x.RAX, WORKER + 0x10)
        self.slots[0x141E3A0] = self.format
        self.slots[DISTRIBUTE] = self.distribute

    def format(self, m):
        # The messages are built and freed, never returned: hand back an empty String.
        self.words(m.regs[x.RDI], 0, 1, 0)
        m.regs[x.RAX] = m.regs[x.RDI]

    def distribute(self, m):
        assert (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RCX]) == (CH, 0, PAYEE), "distributor arguments"
        self.collected.append(signed(m.regs[x.RDX]))

    def trade(self, at):
        """One 0x288-byte record; words that are the same in every record are checked, not reported."""
        w = lambda offset: self.word(at + offset)  # noqa: E731
        for side in (0, 0x120):
            assert [w(side + o) for o in (0, 0x10, 0x20, 0x30, 0xB8)] == [1, 0, 0, 2, TREE], "side constants"
        assert w(0xF0) == w(0x210) and w(0x260) == 0, "record constants"
        assert (w(0x268), self.memory.read(at + 0x270, 4)) == TIME, "time"
        who = [self.memory.bytes_at(at + side + 0xF8, 20) for side in (0, 0x120)]
        return dict(id=w(0xF0), buyer=who[0], buyer_szi=signed(w(8)), seller=who[1], seller_szi=signed(w(0x128)), px=signed(w(0x240)),
                    asset=w(0x248), size=w(0x250), ntl=w(0x258), short=self.memory.read(at + 0x274, 1),
                    isolated=w(0x280) if w(0x278) else None)

    def pairs(self, at):
        """Flat rows of an L1Map with 40-byte rows (asset, side, Vec)."""
        cap, data, head, n = (self.word(at + 8 * i) for i in range(4))
        assert cap != TREE, "more trades than the cases make"
        for i in range(n):
            row = data + 40 * ((head + i) % cap)
            yield self.word(row), self.memory.read(row + 8, 1), self.word(row + 24), self.word(row + 32)

    def probe(self, c):
        self.build(c)
        self.collected, self.seen = [], set()
        m = self.memory
        self.words(WORKER, 0, 0, WORKER + 0x20)
        self.words(WORKER + 0x20 + 0x208, 0)
        m.write(CH + 0x508, 1, c["enabled"])
        self.words(CH + 0x378, TREE if c["dex"] == 0 else 0, 0, 8, 0, 0)
        self.tree_set(IMMEDIATE, sorted(c["immediate"]))
        self.tree_set(ACCOUNTS, sorted(c["checked"]))
        rows = self.take(96 * max(1, len(c["prices"])))
        for i, px in enumerate(c["prices"]):
            self.words(rows + 96 * i, px ^ 0x5A5A, 0, 0, 0, px, 0, 0, 0, px ^ 0x3C3C, 0, 0, 0)
        m.put_bytes(PRICES, bytes(0x300))  # an oracle by value; only its rows are filled, and it is dropped at the end
        self.words(PRICES, len(c["prices"]), rows, len(c["prices"]))
        m.put_bytes(CONTEXT, bytes(0x100))
        self.words(CONTEXT + 0x38, c["next_id"])
        self.words(CONTEXT + 0x60, TIME[0])
        m.write(CONTEXT + 0x68, 4, TIME[1])
        args = {x.RDI: OUT, x.RSI: CH, x.RDX: c["mode"], x.RCX: CONTEXT, x.R8: PRICES, x.R9: ACCOUNTS}
        try:
            self.run(ENTRY, args, (PAYEE, IMMEDIATE))
        except Trap as trap:
            return dict(panic=str(trap))
        trades = []
        for asset, short, data, n in self.pairs(OUT):
            for i in range(n):
                t = self.trade(data + 0x288 * i)
                assert (t["asset"], t["short"]) == (asset, short), "record key"
                trades.append(t)
        closed = {asset: self.read_set(p) for asset, p in self.l1map(OUT + 0x20, 24)}
        recent = {a: signed(self.word(p)) for a, p in self.l1map(CH + 0x380, 8)}
        return dict(trades=trades, closed=closed, rounds=self.word(OUT + 0x40), collected=self.collected, recent=recent,
                    checked=self.read_set(ACCOUNTS), next_id=self.word(CONTEXT + 0x38), alerts=self.alerts, after=self.after())
