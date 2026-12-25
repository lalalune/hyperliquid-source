"""Direct offline execution of the 0x2bc0050 FDE through token and scale helpers."""
from collections import Counter
from hashlib import sha256
from itertools import product
import subprocess

import x86_115 as x

WORLD, TOKENS, PRICES, DEXES, OUTPUT = [x.HEAP_BASE + k for k in (0, 0x1800, 0x2000, 0x2800, 0x4000)]
MAX = (1 << 64)-1
ENTRY = 0x2bc0050
SLOTS = {0x64e7810: 0x3c49220, 0x64e7168: 0x3c49360,
         0x64e7858: 0x63f08e0, 0x64dfaf8: 0x63efec0}
REAL = {0x434f660, 0x4ef4010, 0x26f5c10, 0x3c4b280, 0x45547e0, 0x4217e60,
        0x44e0810, 0x2c94f00} | set(SLOTS.values())


def cases():
    prices = [
        (2, 1, 350, 100, 3, 2), (2, 0, 1, 1, 0, 0),
        (3, 1, 350, 100, 3, 2), (1, 2, 0, 0, 2, 3),
        (2, 1, MAX, 1, 19, 19), (0, 2, 10, MAX, 0, 4),
        (2, 1, 0, 55, 7, 1), (1, 2, 13, 0, 4, 15),
    ]
    sizes = [(0, MAX), (1, 1), (50_000, 100), (MAX//10000, 1),
             (MAX//10000+1, 1), ((1 << 63)-2, 1), ((1 << 63)-1, 1),
             (1 << 32, 1 << 32)]
    bids = [0, 1, 5_000_000, 99_999_999, 100_000_000, 101_000_000, 101_000_001, (1 << 32)-1]
    for layout, config, size, bid in product(range(3), prices, sizes, bids):
        yield (bid, (0, 9999, 10000, 19999)[bid % 4], *size, *config, layout)


def put(m, addr, *values):
    for i, value in enumerate(values):
        m.write(addr + 8*i, 8, value)


class Priority(x.Machine):
    def __init__(self, image):
        super().__init__(image)
        self.real = REAL
        assert all(image.relative()[k] == v for k, v in SLOTS.items())
        self.memory.statics.update(SLOTS)
        self.calls_seen = Counter()

    def step(self, row):
        if row.va in self.real:
            self.calls_seen[row.va] += 1
        return super().step(row)

    def probe(self, args):
        bid, asset, price, lots, hype, quote, p1, p2, d1, d2, layout = args
        m = self.memory
        m.reset(0x4200)
        put(m, WORLD+0x80, int(hype != 3), hype)
        put(m, WORLD+0x90, 0, 8, 0, 3, TOKENS, 3)
        for i, d in enumerate((0, d1, d2)):
            base = 8 if not i else 2
            m.write(TOKENS + 0x158*i + 0x48, 2, base + ((base+d) << 8))
        put(m, WORLD+0x7c0, 2, DEXES, 2)
        put(m, DEXES+0x510*(asset//10000)+0x58, quote)
        rows = [(key, n) for key, n in enumerate((1, p1, p2)) if n]
        if layout == 1:
            put(m, WORLD+0x318, 1 << 63, PRICES, 0, len(rows))
            m.write(PRICES+0xba, 2, len(rows))
            for i, (key, value) in enumerate(rows):
                put(m, PRICES+8+i*8, key)
                put(m, PRICES+0x60+i*8, value)
        else:
            first = 3 if layout == 2 else 0
            put(m, WORLD+0x318, 4, PRICES, first, len(rows))
            for i, pair in enumerate(rows):
                put(m, PRICES+16*((first+i)%4), *pair)
        before = m.bytes_at(WORLD, OUTPUT-WORLD)
        result = self.run(ENTRY, {x.RDI: OUTPUT, x.RSI: bid, x.RDX: asset, x.RCX: price,
                                  x.R8: lots, x.R9: WORLD})
        assert result == OUTPUT and m.bytes_at(WORLD, OUTPUT-WORLD) == before
        status = m.read(OUTPUT, 2)
        value = m.read(OUTPUT+8, 8) if status == 0x1a2 else 0
        return f'{status} {value}'


def verify_fixtures(img, exe):
    fixtures = list(cases())
    request = ''.join(' '.join(map(str, row))+'\n' for row in fixtures).encode()
    rust = subprocess.run([str(exe)], input=request, capture_output=True, check=True).stdout
    machine = Priority(img)
    replies = []
    for i, (row, result) in enumerate(zip(fixtures, rust.decode().splitlines(), strict=True)):
        actual = machine.probe(row)
        assert result == actual, (i, row, actual, result)
        replies.append(actual)
    statuses = Counter(hex(int(row.split()[0])) for row in replies)
    assert len(replies) == 1536 and set(statuses) == {'0x1a2','0x10a','0x6d','0x154','0xb6'}
    data = ('\n'.join(replies)+'\n').encode()
    assert data == rust
    print('direct priority cases', len(replies), 'instructions', machine.steps, dict(statuses))
    return dict(count=len(replies), statuses=dict(statuses), steps=machine.steps,
                inputs=sha256(request).hexdigest(), results=sha256(data).hexdigest(),
                calls={hex(k): v for k,v in sorted(machine.calls_seen.items())})
