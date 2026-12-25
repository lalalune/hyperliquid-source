"""One exchange with a perpetual and a spot market, for node #115 0x2bf9910.

Joins the perpetual world of RE-006-i3915-trigger-modify (book in DEX 0) with
the spot world of RE-006-i3915-spot-modify-whole-call (pair 0 of tokens 1/0).
Orders are placed by interpreted target code. Links between orders are written
into the records, because no placement here makes them:

  resting order (slot, 0x110 bytes): parent +0x30, peer +0x40, children +0x50
  stored order (row, 0xe0 bytes):    parent +0x20, peer +0x30, children +0x40

(an option word and an ID each; the children are a vector {cap, ptr, len}).
The offsets are those of RE-010-node115-exchange-perp-removal and
RE-006-book-peer-links-115. Everything below 0x2bf9910 is interpreted except
the consumers of the event vectors (0x2419810, 0x241a3c0) and the TWAP cancels
(0x2d34fc0 in a DEX, 0x2d34a60 in the spot market), which are counted."""
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
for name in ("RE-006-i3915-trigger-modify", "RE-006-i3915-spot-modify-whole-call"):
    sys.path.insert(0, str(ROOT / "research/work-items" / name))
import replay_trigger as rt  # noqa: E402
import replay_spot_modify as rs  # noqa: E402

r, x, require = rt.r, rt.x, rt.require
require(rs.r is r, "one base module")
CANCEL_USER, PERP_SWEEP, SPOT_SWEEP, TWAPS = 0x2BF9910, 0x23E33B0, 0x23E3680, (0x2D34FC0, 0x2D34A60)
PERP_UNLINK, SPOT_UNLINK, RELEASE = 0x23CE3E0, 0x23D0600, 0x3C0DAF0
CONSUMERS = {0x2419810: "perp", 0x241A3C0: "spot"}
FUNDS = 10**12


class World(rt.TriggerWorld, rs.SpotModifyWorld):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.batches, self.twaps = [], 0
        for at, name in CONSUMERS.items():
            self.calls[at] = lambda c, name=name: self.batches.append(f"{name} {self.q(c.regs[x.RDI] + 16)}")
        for at in TWAPS:
            self.calls[at] = self.twap
        self.real.stubs = self.slots.keys() | self.calls.keys()

    def twap(self, c):
        self.twaps += 1

    def build(self, users):
        super().build(users, funds=[(FUNDS, FUNDS)] * len(users))
        self.PERP = self.B
        B = self.SPOT = self.zero(0x120)  # an empty book, as in the base world
        self.index_map(B, False)
        self.index_map(B + 0x38)
        self.words(B + 0x80, 0, 8, 0, 0, 0)
        for off in (0xA8, 0xC8, 0xE8):
            self.ring(B + off)
        self.words(self.S + 0x3AD8, 1, B, 1)

    # Links
    def link_fields(self, oid):
        """(parent, peer, children) addresses of a resting or stored order in the current book."""
        slab = self.q(self.B + 0x88)
        for slot in (slab + 0x110 * i for i in range(self.q(self.B + 0x90))):
            if self.q(slot) != 2 and self.q(slot + 0xF0) == oid:  # 2 marks a free slot
                return slot + 0x30, slot + 0x40, slot + 0x50
        row = next(row for _, row in self.stored_rows() if self.q(row) == oid)
        return row + 0x20, row + 0x30, row + 0x40

    def links(self, oid):
        parent, peer, children = self.link_fields(oid)
        option = lambda at: str(self.q(at + 8)) if self.q(at) & 1 else "-"
        ids = [str(self.q(self.q(children + 8) + 8 * i)) for i in range(self.q(children + 16))]
        return option(parent), option(peer), ",".join(ids) or "-"

    def stored_line(self, who, row):
        keep = self.b(row + 0x20, 0x38)  # the base reader refuses links
        self.memory.put_bytes(row + 0x20, bytes(0x38))
        try:
            return super().stored_line(who, row)
        finally:
            self.memory.put_bytes(row + 0x20, keep)

    # Both markets
    def both(self):
        out = []
        for name, self.B in (("perp", self.PERP), ("spot", self.SPOT)):
            rows = self.state() if name == "perp" else [
                line for line in r.World.state(self) if line.split()[0] in ("book", "level", "client")]
            oids = [self.q(a + 8) for a in self.index_rows(self.B, 24)] + [self.q(a) for _, a in self.stored_rows()]
            for oid in sorted(oids):
                if (links := self.links(oid)) != ("-", "-", "-"):
                    rows.append("links %d %s %s %s" % (oid, *links))
            out += [f"{name} {row}" for row in rows]
        opened = self.index_rows(self.S + 0x968, 0x60)
        out += ["orders %s %d" % (self.name(self.b(a + 0x48, 20)), self.q(a + 0x28))
                for a in sorted(opened, key=lambda a: self.b(a + 0x48, 20))]
        return out + self.balances()

    def transact(self, op):
        kind, *f = op.split()
        if kind in ("perp", "spot"):
            self.B = self.PERP if kind == "perp" else self.SPOT
            self.ENTRY = r.OP if kind == "perp" else rs.sp.ENTRY
            if f[0] == "peer":
                for a, b in (f[1:3], f[2:0:-1]):
                    self.words(self.link_fields(int(a))[1], 1, int(b))
                return []
            if f[0] == "child":  # child <parent> <child>...
                ids = [int(v) for v in f[2:]]
                at = self.new(8 * len(ids))
                self.live[at] = 8 * len(ids)
                self.words(at, *ids)
                self.words(self.link_fields(int(f[1]))[2], len(ids), at, len(ids))
                for oid in ids:
                    self.words(self.link_fields(oid)[0], 1, int(f[1]))
                return []
            if kind == "spot":
                return rs.sp.Spot.transact(self, " ".join(f))[:1]
            if f[0] == "trigger":  # `modify` of an unknown order with `always` stores the order
                return rt.TriggerWorld.transact(self, " ".join(["modify", f[1], "999999", *f[2:], "1"]))[:1]
            return r.World.transact(self, " ".join(f))[:1]
        require(kind == "expire", op)
        self.batches, self.twaps = [], 0
        self.call(CANCEL_USER, (self.S, self.new(20, r.USERS[f[0]]), 2, 0, 15, 0))
        return ["reply expire events %s twaps %d" % (" ".join(self.batches), self.twaps)]
