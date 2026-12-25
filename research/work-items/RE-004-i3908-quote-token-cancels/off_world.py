"""Spot markets with resting orders, for node #115's disableQuoteToken 0x2c53550 and freezeUser 0x2c55040.

Extends the two-market world of RE-010-i3919-scheduled-cancel-spot-linked to four tokens and four spot
pairs. All orders are placed by interpreted target code (0x58fe4d0, and 0x555d440 for stored trigger
orders). Links between orders are written into the records, as in that packet. Everything below the
two entries is interpreted, with the TWAP cancels on an empty TWAP table; only 0x241a3c0, which takes
the events of a book, is counted instead of run."""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-010-i3919-scheduled-cancel-spot-linked"))
import expire_world as w  # noqa: E402

r, x, rs, require = w.r, w.x, w.rs, w.require
DISABLE, FREEZE, EVENTS = 0x2C53550, 0x2C55040, 0x241A3C0
CANCEL_ALL, CANCEL_ALL_TWAPS, CANCEL_USER, CANCEL_USER_TWAPS = 0x23E8450, 0x2D324A0, 0x23E3680, 0x2D34A60
UNLINK, RELEASE = 0x23D0600, 0x3C0DAF0
TOKENS = [(8, 8), (2, 8), (2, 8), (1, 6)]      # size and wei decimals
OWNER_AT = 0xF8  # of an order slot
PAIRS = [(1, 0), (2, 1), (2, 0), (3, 1)]       # base, quote
ROW = 0x158
FUNDS = 10**13


class World(w.World):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for at in w.TWAPS:                      # interpreted here, on empty tables
            del self.calls[at]
        self.codes = []
        self.real.stubs = self.slots.keys() | self.calls.keys()

    def build(self, users):
        super().build(users)
        S, put, m = self.S, self.words, self.memory
        meta, pairs = self.zero(ROW * len(TOKENS)), self.zero(32 * len(PAIRS))
        for i, (size, wei) in enumerate(TOKENS):
            name = [b"USDC", b"AQ", b"BQ", b"CQ"][i]
            put(meta + ROW * i + 0x30, len(name), self.new(16, name), len(name))
            m.put_bytes(meta + ROW * i + 0x48, bytes((size, wei)))
            listed = [n for n, (base, _) in enumerate(PAIRS) if base == i]
            put(meta + ROW * i + 0x50, len(listed), self.new(32, struct.pack("<%dQ" % len(listed), *listed)), len(listed))
        for i, pair in enumerate(PAIRS):
            put(pairs + 32 * i, *pair)
        put(S + 0x90, len(PAIRS), pairs, len(PAIRS), len(TOKENS), meta, len(TOKENS))
        rows = self.zero(32)
        put(rows, 0, 0, 1, 0)
        put(S + 0x378, 2, rows, 0, 2)           # quote_token_to_status: 0 and 1 are enabled
        states = self.index_rows(S + 0x3F0, 0x70)
        for at in states:
            ring = self.zero(32 * 8)
            self.live[ring] = 32 * 8
            put(at, 8, ring, 0, len(TOKENS))
            for token in range(len(TOKENS)):
                put(ring + 32 * token, token, FUNDS, 0, 0)
        supply = self.zero(16 * len(TOKENS))
        for i in range(1, len(TOKENS)):
            put(supply + 16 * (i - 1), i, w.rs.MAX_SUPPLY)
        put(S + 0x80 + 0x510, len(TOKENS), supply, 0, len(TOKENS) - 1)
        books = self.zero(0x120 * len(PAIRS))
        self.books = [books + 0x120 * i for i in range(len(PAIRS))]
        for i, at in enumerate(self.books):
            self.index_map(at, False)
            self.index_map(at + 0x38)
            put(at + 0x80, 0, 8, 0, 0, 0)
            for off in (0xA8, 0xC8, 0xE8):
                self.ring(at + off)
            put(at + 0x110, i)
        put(S + 0x3AD8, len(PAIRS), books, len(PAIRS))
        self.live[books] = 0x120 * len(PAIRS)
        for off in (0, 0x18, 0x38):             # TWAP table: queue, orders, meta
            self.ring(S + 0x3CE8 + off)
        self.ring(S + 0x4038)                   # reserve accumulators

    def view(self):
        out = []
        for i, self.B in enumerate(self.books):
            rows = [line for line in r.World.state(self) if line.split()[0] in ("book", "level", "client")]
            rows += [self.stored_line(who, row) for who, row in self.stored_rows()]
            owners = [self.name(self.b(at, 20)) for at in self.ring_rows(self.B + 0xE8, 0x70)]
            rows.append("owners " + (",".join(owners) or "-"))
            oids = [self.q(a + 8) for a in self.index_rows(self.B, 24)] + [self.q(a) for _, a in self.stored_rows()]
            for oid in sorted(oids):
                if (links := self.links(oid)) != ("-", "-", "-"):
                    rows.append("links %d %s %s %s" % (oid, *links))
            out += [f"pair {i} {row}" for row in rows]
        cap, ptr, head, count = (self.q(self.S + 0x378 + 8 * i) for i in range(4))
        rows = sorted((self.q(at), self.u(at + 8, 1)) for at in (ptr + 16 * ((head + i) % cap) for i in range(count)))
        out.append("status " + " ".join("%d=%d" % row for row in rows))
        for token in range(len(TOKENS)):
            row = self.q(self.S + 0xB0) + ROW * token + 0x10
            if self.u(row, 4):
                out.append("frozen %d %s" % (token, ",".join(map(self.name, self.address_set(row + 8))) or "-"))
        opened = self.index_rows(self.S + 0x968, 0x60)
        out += ["orders %s %d" % (self.name(self.b(a + 0x48, 20)), self.q(a + 0x28))
                for a in sorted(opened, key=lambda a: self.b(a + 0x48, 20))]
        return out + self.balances()

    def op(self, line):
        kind, *f = line.split()
        if kind == "privilege":                 # an empty freeze set in the token's row
            row = self.q(self.S + 0xB0) + ROW * int(f[0])
            self.words(row + 0x10, 1, 0, 0, 0)
            return []
        if kind in ("disable", "freeze"):
            self.batches = []
            out = self.zero(0x70)
            if kind == "disable":
                self.call(DISABLE, (out, self.S, int(f[0])))
            else:
                self.call(FREEZE, (out, self.S, int(f[0]), self.new(20, r.USERS[f[1]]), 1))
            events = " ".join(b.split()[1] for b in self.batches)
            return ["reply %s %#x events %s" % (kind, self.u(out, 2), events or "-")]
        self.B = self.books[int(kind)]
        self.ENTRY = rs.sp.ENTRY
        if f[0] in ("peer", "child"):           # the joined world has one spot market, `SPOT`
            self.SPOT = self.B
            return w.World.transact(self, " ".join(["spot", *f]))
        if f[0] == "trigger":                   # `modify` of an unknown order with `always` stores it
            user, side, px, lots, (trigger, market, tpsl), cloid = *f[1:5], f[5].split("/"), f[6]
            lane = bytearray(rs.SpotModifyWorld.row(
                self, int(side), int(px), int(lots), 0, None if cloid == "-" else bytes.fromhex(cloid)))
            lane[0:8] = (int(trigger) * 100).to_bytes(8, "little")
            lane[8:10] = bytes((int(market), int(tpsl)))
            lane[32:36] = (rs.SPOT_ASSET + int(kind)).to_bytes(4, "little")
            out = rs.SpotModifyWorld.modify(self, r.USERS[user], 999_999, bytes(lane), 1)
            return ["reply trigger %#x" % self.u(out, 2)]
        require(f[0] == "place", line)
        user, side, px, lots, tif, cloid = f[1:]
        client = None if cloid == "-" else bytes.fromhex(cloid)
        out, _ = self.place(r.USERS[user], int(side), int(px), int(lots), int(tif), 0, client, 0)
        return ["reply refused" if self.q(out) == r.LIMIT else "reply ok %d" % self.q(out + 0x38)]
