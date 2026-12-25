"""Joined step and real priority helper, scoped to a single unit-price token."""
from collections import Counter
from dataclasses import dataclass
from itertools import product
import subprocess

from bounds import describe
from codegen import digest
from replay import Fixture, H, MAX, WORLD, HOUSES, Replay, put, x

TOKEN = x.HEAP_BASE + 0xb000
PRICES = x.HEAP_BASE + 0xc000
SLOTS = {0x64e7810: 0x3c49220, 0x64e7168: 0x3c49360,
         0x64e7858: 0x63f08e0, 0x64dfaf8: 0x63efec0}
REAL = {0x434f660, 0x4ef4010, 0x26f5c10, 0x3c4b280, 0x45547e0, 0x4217e60}
ERROR = (0x2c94f00, 0x57e1600, 0x57e1600)


@dataclass(frozen=True)
class Quote(Fixture):
    layout: int = 0


class Joined(Replay):
    def __init__(self, img, path, lsdas):
        super().__init__(img, path, lsdas)
        assert all(img.relative()[s] == v for s, v in SLOTS.items())
        self.memory.statics.update(SLOTS)
        del self.calls[self.charge]
        self.real.update(REAL | set(SLOTS.values()) | {ERROR[path], self.charge})
        self.results = Counter()
        self.entered = Counter()

    def setup(self, f):
        super().setup(f)
        m = self.memory
        self.ret = None
        self.code = None
        self.amount = None
        m.put_bytes(TOKEN, bytes(0x2000))
        put(m, WORLD + 0x80, int(f.layout != 3), 0)
        put(m, WORLD + 0x90, 0, 8, 0, 1, TOKEN, 1)
        put(m, self.h + 0x58, 0)
        m.write(TOKEN + 0x48, 2, 0x0808)
        if f.layout == 1:
            put(m, WORLD + 0x318, H, PRICES, 0, 1)
            m.write(PRICES + 0xba, 2, 1)
            put(m, PRICES + 8, 0)
            put(m, PRICES + 0x60, 1)
        else:
            at = 3 if f.layout == 2 else 0
            put(m, WORLD + 0x318, 4, PRICES, at, 1)
            put(m, PRICES + 16 * at, 0, 1)
        self.before = m.bytes_at(WORLD, 0x2800), m.bytes_at(HOUSES, 0x4000)
        self.meta = m.bytes_at(TOKEN, 0x2000)

    def step(self, row):
        r, m = self.regs, self.memory
        if row.va in self.real:
            self.entered[row.va] += 1
        if row.va == self.charge:
            assert self.ret is None and r[x.R9] == WORLD
            self.ret = m.read(r[x.RSP], 8)
            self.response = r[x.RDI]
            self.events.append(f'q{r[x.RSI]}.{r[x.RDX]}.{r[x.RCX]}.{r[x.R8]}')
        if row.va == self.ret:
            self.code = m.read(self.response, 2)
            self.amount = m.read(self.response + 8, 8) if self.code == 0x1a2 else None
            self.results[self.code] += 1
        return super().step(row)


def joined_cases():
    for side, layout in product((0, 1), range(4)):
        for k, params in enumerate((
            dict(price=50_000, mcap=7, tcap=5, wide=9),
            dict(reduce=1, pos=-3 if side else 3, left=5, margin=2),
            dict(tcap=4, wide=4, fault='v'),
            dict(price=MAX // 10_000, lots=1, margin=1),
            dict(price=MAX // 10_000 + 1, lots=1),
            dict(price=H - 1, lots=1),
            dict(price=1 << 32, lots=1 << 32, left=MAX, mcap=MAX, tcap=MAX, wide=MAX),
            dict(tags=7, margin=0),
        )):
            for bid in (0, 1, 99_999_999, 100_000_000, 101_000_000, 101_000_001, 2**32 - 1):
                f = Quote(side=side, asset=(0, 10001)[k % 2], layout=layout,
                          bid=bid, **params)
                qty = min(f.lots, f.left, f.mcap, f.tcap, abs(f.pos) if f.reduce else MAX)
                size = f.price * qty
                status = (0x10a if layout == 3 else 0x154 if size >= H - 1
                          else 0x6d if size > MAX // 10_000 else 0xb6 if bid > 101_000_000
                          else 0)
                yield Quote(**{**vars(f), 'quote': status})


def verify_join(img, tables, exe):
    fixtures = list(joined_cases())
    batch = ''.join(t.line() + '\n' for t in fixtures).encode()
    rust = subprocess.run([str(exe)], input=batch, capture_output=True, check=True).stdout
    lines = rust.decode().splitlines()
    assert len(lines) == len(fixtures) == 448
    results = []
    for idx in range(3):
        c = Joined(img, idx, tables)
        seen = []
        for i, (f, line) in enumerate(zip(fixtures, lines)):
            try:
                value = c.trial(f)
                assert c.memory.bytes_at(TOKEN, 0x2000) == c.meta
                assert c.code == ((f.quote or 0x1a2) if f.tags & 8 else None)
                assert value == line, (value, line)
                seen.append(value)
            except Exception:
                print('joined', idx, i, f, c.code, c.amount)
                raise
        assert sum(c.results.values()) == 392
        assert set(c.results) == {0x1a2, 0xb6, 0x10a, 0x6d, 0x154}
        assert ('\n'.join(seen) + '\n').encode() == rust
        statuses = {hex(k): v for k, v in sorted(c.results.items())}
        print('priority', hex(c.charge), len(seen), c.steps, statuses)
        results.append(dict(entry=hex(c.entry), cases=len(seen), steps=c.steps,
                            status_counts=statuses, absent=len(seen) - sum(c.results.values()),
                            helpers={hex(k): n for k, n in sorted(c.entered.items())}))
    links = sorted(REAL | set(SLOTS.values()) | set(ERROR))
    return dict(legs=results, inputs_sha256=digest(batch), traces_sha256=digest(rust),
                slots={hex(k): hex(v) for k, v in SLOTS.items()},
                helpers=[describe(img, a) for a in links])
