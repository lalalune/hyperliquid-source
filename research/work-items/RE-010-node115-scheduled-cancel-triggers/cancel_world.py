"""What a due `scheduleCancel` removes: node #115 0x2bf9910 run whole.

Extends the world of RE-006-i3915-trigger-modify. The driver calls
0x2bf9910(exchange, &user, 2, _, 15, 0) for each user whose time has come
(0x2be2411). Everything below it is interpreted except the two consumers of
the event vectors (0x2419810, 0x241a3c0), which only count the events here."""
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-006-i3915-trigger-modify"))
import replay_trigger as rt  # noqa: E402

r, x, require = rt.r, rt.x, rt.require
CANCEL_USER, SWEEP, SELECT, UNLINK, TWAPS = 0x2BF9910, 0x23E33B0, 0x23F64C0, 0x23CE3E0, 0x2D34FC0
CONSUMERS = (0x2419810, 0x241A3C0)


class World(rt.TriggerWorld):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.events_seen, self.twaps = [], 0
        for at in CONSUMERS:
            self.calls[at] = self.consume
        self.calls[TWAPS] = self.twap
        self.real.stubs = self.slots.keys() | self.calls.keys()

    def consume(self, c):
        # Vec {cap, ptr, len} of 0x2b8-byte records, passed by address.
        self.events_seen.append((c.regs[x.RDI], self.q(c.regs[x.RDI] + 16)))

    def twap(self, c):
        self.twaps += 1

    def transact(self, op):
        kind, *f = op.split()
        if kind == "expire":  # expire <user> [<last argument>]
            self.events_seen, self.twaps = [], 0
            user = self.new(20, r.USERS[f[0]])
            self.call(CANCEL_USER, (self.S, user, 2, 0, 15, int(f[1]) if len(f) > 1 else 0))
            counts = " ".join(str(n) for _, n in self.events_seen)
            return ["reply expire events %s twaps %d" % (counts, self.twaps)] + self.state()
        if kind == "sweep":  # sweep <user> <mode>: one book, as 0x22f2109 calls it
            user, events = self.new(20, r.USERS[f[0]]), self.new(24)
            self.words(events, 0, 8, 0)
            self.call(SWEEP, (self.B, user, int(f[1]), self.S, events, 15))
            return ["reply sweep events %d" % self.q(events + 16)] + self.state()
        return super().transact(op)
