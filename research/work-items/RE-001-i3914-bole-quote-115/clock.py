"""RE-001 #3914. Trace capped BOLE accrual at the four caller sites of #115."""
from collections import Counter
from itertools import product
import struct
import sys

from inline import Inline
from outflow import setup, fixture
from paired import Trace, Other
from settlement import Settlement
from verify import HERE, MAX, OUT, REGISTRY, ROW, SCALE, SHA, STATE, cpu, require

DAY = (2024 << 13) | 22
START = DAY, 100, 0
YEAR = DAY+365*16, 21700, 0
CURVE = SCALE//20, SCALE, SCALE//5, SCALE//2
FEE_FIELDS = (0x2c64347, 0x55e3247, 0x2bb8d7a, 0x55e0f54)


class Timing:
    curve = CURVE

    def step(self, row):
        if row.va == 0x36a0200:
            r, m = self.regs, self.memory
            self.entries.append((m.bytes_at(r[cpu.RDI], 172), m.bytes_at(r[cpu.RSI], 12), r[cpu.RDX]))
        return super().step(row)

    def fixture(self, *args, **kw):
        self.entries = []
        leg = super().fixture(*args, **kw)
        m = self.memory
        m.put_bytes(STATE+96, self.clock)
        m.put_bytes(ROW+8+160, struct.pack('<3I', *START))
        m.put_bytes(ROW+8+128, struct.pack('<4Q', *self.curve))
        m.write(REGISTRY+32, 8, self.rate)
        return leg


def machines(image, patches=None):
    return [setup(type('Timed', (Timing, cls), {})(image, patches)) for cls in (Trace, Other, Settlement, Inline)]


def join(values):
    return ','.join(map(str, values))


def cases():
    for op, mode, rate, now in product(range(4), range(2), (0, SCALE//4, SCALE, SCALE+1, MAX), (
            START, (DAY, 99, 999999999), (DAY, 100, 1), (DAY, 100, 1000000),
            (DAY+182*16, 100, 0), (YEAR[0], 21699, 999999999), YEAR, (YEAR[0], 21700, 1000000))):
        for amount in (None, 0, 1, 100, 101, 500):
            yield op, mode, 1800, rate, now, amount
    for op, cash in product((1, 2), (MAX-98, MAX-95, MAX)):
        yield op, 0, cash, SCALE//4, YEAR, None


def trial(group, case, control=False):
    op, mode, cash, rate, now, supplied = case
    debt = 150 if op == 2 and cash != 1800 else 100
    args = (op, mode, 0, SCALE//2, debt, 500, 350, 1000, cash, SCALE, 5_000_000)
    inputs, _, prepare = fixture(*args)
    if op in (1, 2):
        inputs = (op, 100, *inputs[2:])
    clock = struct.pack('<3I', *now)
    first, second, nested, inline = group
    for m in group:
        m.mode, m.rate, m.clock = mode, rate, clock
    nested.explicit = supplied
    result = nested.evaluate(*inputs, prepare=prepare)
    tag, summary = result[-2:]
    mem = nested.memory
    code = mem.read(OUT+8, 1) if tag == 3 else 0
    ids = [nested]
    if supplied is None:
        a = first.trial(inputs, mode, prepare)
        b = second.trial(inputs, mode, prepare)
        require(a == b and a[0] == result, 'standalone traces')
        ids += [first, second]
        if a[1]:
            require(a[1][0][:172] == mem.bytes_at(OUT, 172), 'reserve')
        if op in (0, 3):
            inline.simulate(args, a, 0, True)
            ids.append(inline)
    for m in ids:
        require(m.entries == nested.entries, 'accrual arguments')
    for data, ts, fee in nested.entries:
        require(data[160:] == struct.pack('<3I', *START), 'stale reserve')
        require(ts == clock and fee == (0 if control else rate), 'wrong clock or fee')
    words = ['-', '-', '-']
    if tag < 2:
        words = [mem.read(OUT+88, 8), mem.read(OUT+120, 8), join(struct.unpack('<3I', mem.bytes_at(OUT+160, 12)))]
    return tag, code, len(nested.entries), summary, *words


def previews(image):
    from sequence import Pair, PAIR
    require(image.exact_fde(PAIR) == (PAIR, 0x55defc5), 'preview range')
    m = setup(type('TimedPair', (Timing, Pair), {})(image))
    m.rate = SCALE//4
    lines = ['mode curve now withdrawn borrowed total entry_clocks']
    for mode, normal, now in product(range(2), range(2), (
            START, (DAY, 100, 1), (DAY, 100, 1000000), YEAR, (YEAR[0], 21700, 1000000))):
        args = ((0, 1, 0, 3*SCALE//4, 300, 500, 350, 1000, 1800, SCALE, 5_000_000) if mode else
                (3, 0, 0, SCALE//2-1, 100, 500, 350, 1000, 1800, SCALE+1, 5_000_000))
        m.curve = CURVE if normal else (0, 0, 0, SCALE//2)
        m.clock = struct.pack('<3I', *now)
        amounts = m.pair(args)
        clocks = [struct.unpack('<3I', data[160:]) for data, _, _ in m.entries]
        require(clocks[0] == START and len(clocks) == 1 + bool(amounts[1]), 'preview entries')
        require(all(ts == m.clock and fee == m.rate for _, ts, fee in m.entries), 'preview clock')
        if now == (DAY, 100, 1000000):
            require(clocks == ([START] if normal else [START, now]), 'second operation')
        lines.append(' '.join(map(str, (mode, normal, join(now), *amounts, *map(join, clocks)))))
    print(len(lines)-1, 'withdrawal then borrowing previews')
    return '\n'.join(lines)+'\n'


def run(image):
    group = machines(image)
    for cls, n in zip(group, (0x2042, 8338, 9763, 9978), strict=True):
        require(image.exact_fde(cls.entry) == (cls.entry, cls.entry+n), 'caller range')
    records = ['op mode cash fee clock amount tag code calls moved,shares,carried,total,cash,fees,pending borrow supply published']
    counts = Counter()
    for case in cases():
        result = trial(group, case)
        tag, code, calls = result[:3]
        counts['tag'+str(tag)] += 1
        counts['accruals'] += calls
        counts['retried'] += calls > 1
        counts['refused_after_accrual'] += bool(code and calls)
        counts['clock_advanced'] += tag < 2 and result[-1] != join(START)
        records.append(' '.join(map(str, (*case[:4], join(case[4]), case[5], *result))))
    print('node #115', SHA)
    print(len(records)-1, 'settlements', dict(sorted(counts.items())))
    patches = {}
    for va in FEE_FIELDS:
        require(image.blob[image.offset(va)] == 32, 'rate displacement')
        patches[va] = 40
    changed = machines(image, patches)
    for op in range(4):
        case = (op, 0, 1800, SCALE//4, YEAR, None)
        a, b = trial(group, case), trial(changed, case, True)
        require(a[0] == b[0] == 1 and a[3:] != b[3:], 'fee control')
        print('rate offset +40 changes op', op, a[3], 'to', b[3])
    return '\n'.join(records)+'\n'


if __name__ == '__main__':
    image = cpu.load_image(expected=SHA)
    for name, rows in (('clock', run(image)), ('preview-clock', previews(image))):
        path = HERE/(name+'.txt')
        if sys.argv[1:] == ['--write']:
            path.write_text(rows)
        require(rows == path.read_text(), name+' vectors')
