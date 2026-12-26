"""Follow #115 spot quotes into their fill records and fee ledgers."""
from pathlib import Path
import importlib.util
import struct
import sys


def module(name):
    path = Path("research/work-items") / ("RE-010-node115-exchange-spot-" + name) / "verify.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


out = module("outcome-fees")
credit = module("credit")
x = out.x
image = x.load_image(x.BINARY, out.TARGET)
print("node115", out.TARGET)
credit.USERS[2:4] = [bytes([n])*20 for n in (7, 8)]


class Trace(out.Replay):
    def step(self, row):
        if row.va == 0x3c16680:
            self.ptr = self.regs[x.RDI]
        if row.va == 0x3c11fd0:
            self.quote = self.memory.bytes_at(self.ptr, 0x88)
        return super().step(row)


class Writer(credit.Replay):
    def run(self, entry, args, stack=()):
        assert entry == credit.MAIN
        # The consumer reorders the trailing asset, price and lots. Both
        # layouts retain the participant's record at side +0x38.
        at = credit.PAIR + 0x128*self.f.side
        assert self.memory.bytes_at(at + 0x100, 20) == self.user
        self.memory.put_bytes(at + 0x38, self.record)
        return super().run(entry, args, stack)


for side in (0, 1):
    for builder in (-1, 10):
        for active in (0, 1):
            f = out.Fixture(side=side, trial=active, referral=active, builder=builder,
                            scale=1, asset=1, hold=79_999)
            trace = Trace(image)
            trace.probe(f)
            assert {0x3c0e500, 0x3c11de0, 0x3c16680, 0x3c11fd0} <= trace.seen
            base = out.PAIR + 0x128*side
            w = Writer(image)
            w.user = trace.memory.bytes_at(base + 0x100, 20)
            w.record = trace.memory.bytes_at(base + 0x38, 0x88)
            debit, rebate, trial = struct.unpack_from("<QQQ", trace.quote, 0x60)
            assert debit == ((1500, 13124), (6000, 26250))[side][active] + (1000 if builder > 0 else 0)
            assert rebate == 0 and trial == (11812, 21000)[side]*active
            if side:
                assert 0x3c0ef8c in trace.seen and w.record == trace.quote
            elif builder < 0:
                assert struct.unpack_from("<Q", w.record)[0] == 2
            else:
                assert struct.unpack_from("<Q", w.record)[0] == 0
                assert struct.unpack_from("<Q", w.record, 0x40)[0] == 1
                assert struct.unpack_from("<QQQ", w.record, 0x60) == (1, 0, 0)
            result = w.probe(credit.Fixture(side=side, price=f.price, lots=f.lots, asset=f.asset,
                                           taker=f.taker, classified=1, present=0))
            assert 0x3c10000 in w.seen
            assert (0x3c1ae50 in w.seen) == bool(side or builder > 0)
            assert result.split()[5] == "-"
            print("case", side, builder, active)
            print("quote", trace.quote.hex())
            print("record", w.record.hex())
            print("ledger", result)
