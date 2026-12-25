#!/usr/bin/env python3
"""RE-007 #3920: run node #115 raw 2 (setOracle) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed.

The DEX row is made by the target itself: the harness of RE-007-i3920-dex-existing-asset-route
runs the constructor 0x4469de0, the asset step 0x38b3f90 and the commit 0x38b4550, once
for the DEX and once per further asset. Each vector starts from that image, sets a few
words (SETUP below), then runs the dispatcher 0x2c47660 once per action. For a success
this includes the whole risk step 0x2bf2ed0 of a DEX without users.

Exchange fields: +0x60 block time, +0x7c0 rows, +0x3ac0 states, +0xb9a chain byte; the
other bytes are zero. Action image: tag 2, +8 oracle map, +0x28 external map (rings of
48-byte pairs of Strings), +0x48 DEX name, +0x60 Vec of 32-byte mark maps.

SETUP words written by the harness, all else is the target's own state:
  last    word +0x108 of the 0x120-byte book row (last trade)
  bid/ask not set: the books are empty
  lane    price and daily price of one oracle lane
  range   row +0x470, the largest factor to the daily price
  state   row +0x468, the disabled byte
  star    row +0x408, the Star tag
  grant   sub-deployer map of the schema at +0x50
  live    raw 3 (haltTrading, false) through the same dispatcher
Modelled: the allocator, libc memory functions, the panic slots, the monotonic clock
0x5c842e0 (a constant), rayon's current worker 0x5bbd780/0x5bbc210 (no pool) and, for
raw 3 only, the stake check 0x2c59480 (always satisfied).
The copy 0x55aca20 also appends a record of the update to a log file (0x4e3b6a0, not run
here; the number of calls is printed). Reads of .bss return zero.
The 32-bit form of cvtsi2sd is computed here, since tools/x86_115.py refuses it.

    python3 -B research/work-items/RE-007-i3920-set-oracle/verify.py [--write]
"""
import argparse
import datetime
import hashlib
import importlib.util
import multiprocessing
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_').lower(), ITEMS / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


E = load('RE-007-i3920-dex-existing-asset-route')
INSERT = load('RE-010-node115-sub-deployer-table-insert')
C, S, V, X, IMG = E.C, E.S, E.V, E.X, E.IMG
ORACLE, BODIES = HERE / 'oracle.tsv', HERE / 'bodies.tsv'
RECORDER = 0x4e3b6a0      # writes one 0xc8-byte record to an hourly log
DISPATCH, COPIES, SPLIT = 0x2c47660, {0x55aca20: 0xb70, 0x55b2720: 0}, 0x7c0
NONE = 1 << 63
X.HEAP_SIZE = 0x800000        # copy 0x55aca20 clones the lists for its log record
OWNER, OTHER = V.D, bytes([0x11]) * 20
ASSETS = [('xyz:TEST', 2, '10.5'), ('xyz:B', 1, '2.25'), ('xyz:C', 0, '0.031'), ('xyz:D', 5, '64000')]
TABLES = [(0x60a7a8, 'payload-stage'), (0x60a848, 'body'), (0x5fe5ac, 'admission selection 0x2947ff0')]
ANCHORS = [      # address, the bytes there, what
    (0x2c47b33, 'b109', 'permission action 9'),
    (0x2c49ef3, '0f84', 'body: Star tag'),
    (0x4527c26, '4983fc02', 'at most two mark lists'),
    (0x2d19aa7, '807c241601', 'price write: the one percent step for kind 1'),
    (0x2bf2f95, 'ba02000000', 'risk step: seconds between updates'),
    (0x2bf2f9d, 'b90065cd1d', 'risk step: and nanoseconds'),
]
CONTROLS = [
    ({0x2c47b34: 0x10}, 'permission action 9 -> 16 (0x2c47b33)'),
    ({0x2c47d67: 0x0f}, 'oracle count bound 10000 -> 9999 (0x2c47d63)'),
    ({0x2c47dc4: 0x11}, 'external count bound 10000 -> 10001 (0x2c47dc0)'),
    ({0x2c47eaa: 0x0f}, 'mark list count bound 10000 -> 9999 (0x2c47ea7)'),
    ({0x2c49ef4: 0x85}, 'Star test je -> jne (0x2c49ef3)'),
    ({0x4527c29: 0x03}, 'mark lists 2 -> 3 (0x4527c26)'),
    ({0x2d19a6d: 0x84}, 'daily band test, jne -> je (0x2d19a6c)'),
    ({0x2d19aab: 0x02}, 'one percent step for the external price (0x2d19aa7)'),
    ({0x2d19b20: 0x82}, 'one percent step test jae -> jb (0x2d19b1f)'),
    ({0x2bf2f96: 0x03}, 'time between updates 2.5 s -> 3.5 s (0x2bf2f95)'),
    ({0x2bf2f9e: 0x01}, 'time between updates one nanosecond more (0x2bf2f9d)'),
    ({0x2bf30ad: 0x83}, 'update at the end of the interval refused, ja -> jae (0x2bf30ac)'),
]
JOBS = 4


def flags(year):
    first = datetime.date(2000 + year % 400, 1, 1).weekday()
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return (6, 7, 1, 2, 3, 4, 5)[first] | (0 if leap else 8)


def words(spec):
    """'year/ordinal/second.nanos' -> the three words"""
    year, ordinal, rest = spec.split('/')
    second, nanos = rest.split('.')
    year = int(year)
    return struct.pack('<iII', year << 13 | int(ordinal) << 4 | flags(year), int(second), int(nanos))


def show(raw):
    date, second, nanos = struct.unpack('<iII', raw)
    if date == 0:
        return 'none'
    return '%d/%d/%d.%09d' % (date >> 13, date >> 4 & 511, second, nanos)


def expand(text):
    """'9*30' is thirty nines"""
    head, star, count = text.partition('*')
    return head[:-1] + head[-1] * int(count) if star else text


def pairs(text):
    """'B=2.2 C=1' -> sorted (coin, price) with the prefix of the DEX unless there is a colon; '/BTC' is a coin of Main"""
    out = []
    for item in text.split():
        coin, _, price = item.partition('=')
        coin = coin[1:] if coin[0] == '/' else coin if ':' in coin else 'xyz:' + coin
        out.append((expand(coin).encode(), expand(price).encode()))
    return sorted(out)


class Exchange(E.Route):
    def __init__(self, patches=None):
        super().__init__(patches)
        self.entry, self.gap = DISPATCH, 0
        self.stub(0x5c842e0, lambda vm: self.pair(vm, 1000, 0))
        self.stub(0x5bbd780, lambda vm: self.pair(vm, self.worker))
        self.stub(0x5bbc210, lambda vm: self.pair(vm, self.worker + 0x10))
        self.stub(0x2c59480, lambda vm: vm.memory.write(vm.regs[X.RDI], 2, 0x1a2))
        self.records = 0
        self.stub(RECORDER, self.record)
        inner = self.vm.step

        def step(row):
            if row.op == 'cvtsi2sd' and not self.vm.encoding_rex(row) & 8:
                value = self.vm.get(row.b, 4)
                self.vm.set_low(row.a[1], X.to_bits(float(value - (value >> 31 << 32))))
                return row.next
            return inner(row)
        self.vm.step = step
        low, size = (IMG.named['.bss'][k] for k in ('address', 'size'))
        zeros, locate = bytearray(size), self.mem.locate
        self.mem.locate = lambda at, n: (zeros, at - low) if low <= at and at + n <= low + size else locate(at, n)
        first, *rest = ASSETS
        case, steps = E.scenario([E._a(n.encode(), px=p.encode(), szd=d) for n, d, p in rest])
        self.chain(case)
        self.k = case['perp_count']
        for a in steps:
            if self.existing(case, self.k, a)['asset'] != '0x1a2':
                raise X.Halt('the asset %r was refused' % a)
        self.worker = self.zero(0x300)
        self.q(self.worker + 0x10, self.worker + 0x20)
        ctx = self.ctx = self.zero(0x4400)
        for off, vec in ((0x7c0, V.ROWS_VEC), (0x3ac0, V.CH_VEC)):
            self.mem.put_bytes(ctx + off, self.mem.bytes_at(vec, 24))
        self.mem.write(ctx + 0xb9a, 1, 1)
        self.row, self.state = self.slot(self.k)
        self.base = bytes(self.mem.heap), self.cursor, dict(self.live)
        self.vm.seen.clear()

    def stub(self, va, f):
        self.vm.slots[va] = self.vm.calls[va] = f
        self.vm.real = V.Text(frozenset(self.vm.calls))

    def record(self, vm):
        self.records += 1

    @staticmethod
    def pair(vm, rax, rdx=None):
        vm.regs[X.RAX] = rax
        if rdx is not None:
            vm.regs[X.RDX] = rdx

    def zero(self, n):
        self.cursor = (self.cursor + 15) & ~15
        at = self.cursor
        self.mem.put_bytes(at, bytes(n))
        self.live[at] = n
        self.cursor += n
        return at

    def string(self, at, text):
        self.q(at, len(text)), self.q(at + 8, self.own(text)), self.q(at + 16, len(text))

    def ring(self, at, items):
        n = len(items)
        cap = n + 2 if n else 0         # filled from the last slot, so it wraps
        head = cap - 1 if n else 0
        ptr = self.zero(48 * cap) if cap else 8
        for i, (coin, text) in enumerate(items):
            self.string(ptr + 48 * ((head + i) % cap), coin)
            self.string(ptr + 48 * ((head + i) % cap) + 24, text)
        for j, value in enumerate((cap, ptr, head, n)):
            self.q(at + 8 * j, value)

    def grant(self, tags):
        outer = self

        class Shim(INSERT.Harness):
            def __init__(self):
                self.m = type('M', (), {'memory': outer.mem})

            def alloc(self, n, align=8):
                return outer.zero(n)
            zeroed = alloc

            def put(self, at, value, n=8):
                outer.mem.write(at, n, value)
        Shim().ring(self.mem.read(self.row + 0x4a0, 8) + 0x50, None, [(t, ['A']) for t in tags])

    # -- state ---------------------------------------------------------------
    def lane(self, index, kind):
        return self.mem.read(self.row + 0x150, 8) + 0x60 * index + 0x20 * kind

    def text_state(self):
        m, out = self.mem, []
        for i in range(m.read(self.row + 0x158, 8)):
            lanes = ['%d:%d@%s' % (m.read(self.lane(i, k), 8), m.read(self.lane(i, k) + 8, 8),
                                   show(m.bytes_at(self.lane(i, k) + 16, 12))) for k in range(3)]
            out.append(' '.join(lanes))
        times = [show(m.bytes_at(self.row + at, 12)) for at in (0x4f0, 0x4fc)]
        if times[0] != times[1]:
            raise X.Halt('the two update times differ: %r' % times)
        return '%s | %s | %s' % (' , '.join(out), ' '.join(str(a % 10000) for a in self.tracked(self.row)) or '-', times[0])

    def allowed(self):
        """Offsets of the heap that a success may change."""
        lanes = self.mem.read(self.row + 0x150, 8)
        out = set(range(self.row + 0x4f0, self.row + 0x508))
        for i in range(self.mem.read(self.row + 0x158, 8)):
            for k in range(3):
                at = lanes + 0x60 * i + 0x20 * k
                out.update(range(at, at + 8))
                out.update(range(at + 16, at + 28))
        return {a - X.HEAP_BASE for a in out}

    # -- one vector ----------------------------------------------------------
    def call(self, action, caller, setup=False):
        who = self.zero(0x18)
        self.mem.put_bytes(who, caller)
        out, ctx = self.zero(0x100), self.ctx
        entry, gap = (DISPATCH, 0) if setup else (self.entry, self.gap)
        if gap:
            body = self.mem.bytes_at(ctx, 0x4400)
            ctx = self.zero(0x4400 + gap)
            self.mem.put_bytes(ctx, body[:SPLIT] + b'\xee' * gap + body[SPLIT:])
        self.vm.run(entry, {X.RDI: out, X.RSI: ctx, X.RDX: who, X.RCX: action})
        tag = self.mem.read(out, 1)
        word = lambda at: self.mem.read(at, 8)
        if tag == 0xe:
            return 'ok', []
        if tag == 0xc:
            ptr, n = word(out + 0x10), word(out + 0x18)
            return 'ok', [self.mem.bytes_at(word(ptr + 24 * i + 8), word(ptr + 24 * i + 16)).decode() for i in range(n)]
        if tag != 0xf:
            raise X.Halt('result byte %#x' % tag)
        status = self.mem.read(out + 0x10, 2)
        text = self.mem.bytes_at(word(out + 0x20), word(out + 0x28)).decode() if status == 0xf0 else ''
        return ('%#x %s' % (status, text)).strip(), []

    def setup(self, item):
        what, _, rest = item.partition(' ')
        m = self.mem
        if what == 'last':
            index, price = rest.split()
            m.write(m.read(self.state + 8, 8) + 0x120 * int(index) + 0x108, 8, int(price))
        elif what == 'lane':
            index, kind, price, daily = map(int, rest.split())
            self.q(self.lane(index, kind), price), self.q(self.lane(index, kind) + 8, daily)
        elif what == 'range':
            self.q(self.row + 0x470, int(rest))
        elif what == 'state':
            m.write(self.row + 0x468, 1, int(rest))
        elif what == 'star':
            self.q(self.row + 0x408, 0)
        elif what == 'grant':
            self.grant([int(t) for t in rest.split()])
        elif what == 'live':
            for coin in rest.split():
                action = self.zero(0xa0)
                m.write(action, 1, 3)
                self.string(action + 8, ('xyz:' + coin).encode())
                if self.call(action, OWNER, setup=True) != ('ok', []):
                    raise X.Halt('raw 3 refused')
        else:
            raise ValueError(item)

    def run(self, vector):
        _, setup, caller, actions = vector
        self.mem.heap[:], self.cursor, self.live = self.base[0], self.base[1], dict(self.base[2])
        self.mem.put_bytes(self.ctx + 0x60, words(T0))
        for item in setup:
            self.setup(item)
        before = self.text_state()
        last = [self.mem.read(self.mem.read(self.state + 8, 8) + 0x120 * i + 0x108, 8) for i in range(len(ASSETS))]
        results = []
        for when, name, oracle, marks, external in actions:
            self.mem.put_bytes(self.ctx + 0x60, words(when))
            action = self.zero(0xa0)
            self.mem.write(action, 1, 2)
            self.ring(action + 8, pairs(oracle)), self.ring(action + 0x28, pairs(external))
            self.string(action + 0x48, expand(name).encode())
            n = len(marks)
            ptr = self.zero(32 * n) if n else 8
            for i, mark in enumerate(marks):
                self.ring(ptr + 32 * i, pairs(mark))
            self.q(action + 0x60, n), self.q(action + 0x68, ptr), self.q(action + 0x70, n)
            end = self.cursor - X.HEAP_BASE
            old, listed = bytes(self.mem.heap[:end]), self.text_state()
            status, warnings = self.call(action, {'owner': OWNER, 'A': INSERT.USERS['A'], 'other': OTHER}[caller])
            new, now = bytes(self.mem.heap[:end]), self.text_state()
            first = action - X.HEAP_BASE        # the action itself is consumed
            moved = {i for i in range(0, first) if old[i] != new[i]} if old[:first] != new[:first] else set()
            if (status != 'ok' and moved) or not moved <= self.allowed():
                raise X.Halt('other bytes changed: %s' % sorted(map(hex, moved))[:4])
            results.append('%s ~ %s ~ %s' % (status, ' ^ '.join(warnings) or '-', '=' if now == listed else now))
        return ' '.join(map(str, last)), before, ' ;; '.join(results)


T0 = '2026/100/40.000000005'
T2 = '2026/100/42.500000004'
T3 = '2026/100/42.500000005'
FULL = 'TEST=10.5 B=2.25 C=0.031 D=64000'


def act(oracle=FULL, marks=(), external=FULL, when=T0, name='xyz'):
    return when, name, oracle, tuple(marks), external


def case(label, *actions, setup=('live TEST B C D',), caller='owner'):
    return label, tuple(setup), caller, actions or (act(),)


def swap(coin, text):
    """FULL with another price of one coin ('' leaves it out)"""
    return ' '.join(p for p in FULL.split() if not p.startswith(coin + '=')) + (' %s=%s' % (coin, text) if text != '' else '')


def many(n):
    return ' '.join('%05d=1' % i for i in range(n))


TEXTS = ['0', '-1', '-0.0', '2.3', '2.30000', '2.300004', '2.300005', '2.300015', '2.300025', '1e0', '1e400', 'x', '', 'NaN', '22.5', '22.50001',
         '22.50002', '0.225', '0.22499', '0.00001', '0.000004', '79228162514264337593543950335', '79228162514264337593543950336', '2.2999999999999999999999999999999',
         '2.3*99', '2.3*100', '2.3*97', '2.3*98', '184467440737096', '1e14']


def vectors():
    yield case('plain')
    yield case('new-dex', setup=())
    yield case('new-dex-empty', act('', (), ''), setup=())
    yield case('new-dex-one', act('B=2.3', (), 'B=2.31'), setup=())
    yield case('live-empty', act('', (), ''))
    yield case('one-live', act('', (), 'C=0.03'), setup=('live C',))
    yield case('one-live-other-external', act('', (), 'B=2.3'), setup=('live C',))
    for text in TEXTS:
        yield case('oracle-text', act(swap('B', text)))
        yield case('external-text', act(external=swap('B', text)))
        yield case('mark-text', act(marks=['B=' + text]))
    # Which refusal comes first.
    yield case('bad-oracle-and-external', act(swap('B', 'x'), (), swap('A', '1')))
    yield case('bad-oracle-and-external', act(FULL + ' Q=1', (), swap('B', 'x')))
    yield case('bad-oracle-and-external', act(swap('B', '1*101'), (), swap('B', 'x')))
    yield case('bad-oracle-and-external', act(swap('B', 'x'), (), swap('B', '1*101')))
    yield case('bad-coins-in-order', act('A=x B=1*101'))
    yield case('bad-coins-in-order', act('B=1*101 C=x'))
    yield case('bad-coins-in-order', act('B=x C=1*101 Q=1'))
    yield case('bad-external-and-missing', act(external='B=x'))
    yield case('missing-and-bad-mark', act(marks=['B=x'], external='B=2.3'))
    yield case('unknown-oracle-coin', act(FULL + ' Q=1'))
    yield case('unknown-external-coin', act(external=FULL + ' Q=1'))
    yield case('unknown-mark-coin', act(marks=['Q=1']))
    yield case('unknown-coin-long-text', act(FULL + ' Q=1*101'))
    # The coins of all maps are looked up after the permission and before the Star tag.
    yield case('unknown-prefix', act(FULL + ' abc:B=1'))
    yield case('coin-100', act(FULL + ' Y*96=1'))
    yield case('coin-101', act(FULL + ' Y*97=1'))
    yield case('coin-of-main', act(FULL + ' /BTC=1'))
    yield case('coin-of-main', act('', (), '/BTC=1'), setup=())
    yield case('coin-of-main', act(marks=['', '/ETH=1']))
    yield case('coin-of-main', act(FULL + ' /SOL=1'))
    yield case('coins-in-order', act('Q=1', ['Y*97=1'], '/BTC=1'))
    yield case('coins-in-order', act('/BTC=1', ['Q=1'], 'Y*97=1'))
    yield case('coins-in-order', act('', ['/BTC=1', 'Q=1'], 'abc:A=1'))
    yield case('coins-in-order', act('', ['B=1', '/BTC=1', 'Q=1'], ''))
    yield case('coins-in-order', act('B=1 /BTC=1 abc:A=1'))
    yield case('unknown-mark-and-missing', act(marks=['Q=1'], external='B=2.3'))
    yield case('unknown-mark-and-bad-text', act(swap('B', 'x'), ['Q=1']))
    yield case('too-soon-and-unknown', act(), act(FULL + ' Q=1'))
    yield case('stranger-unknown-coin', act(FULL + ' Q=1'), caller='other')
    yield case('star-unknown-coin', act(FULL + ' Q=1'), setup=('live TEST B C D', 'star'))
    yield case('disabled-unknown-coin', act(FULL + ' Q=1'), setup=('live TEST B C D', 'state 1'))
    yield case('missing-external', act(external=swap('TEST', '')))
    yield case('missing-oracle', act(swap('C', '')))
    yield case('missing-oracles', act('TEST=10.5'))
    yield case('marks-0', act(marks=['']))
    yield case('marks-3', act(marks=['', '', '']))
    yield case('marks-3-and-missing', act(marks=['', '', ''], external='B=2.3'))
    yield case('marks-3-and-bad-text', act(marks=['B=x', '', '']))
    yield case('marks-2-second-bad', act(marks=['B=2.3', 'C=x']))
    # Mark: the median of the submitted marks and the last trade.
    for marks in (['B=2.26'], ['B=2.24'], ['B=2.26', 'B=2.27'], ['B=2.24', 'B=2.27'], ['B=2.24', 'B=2.23'], ['B=2.26', ''],
                  ['', 'B=2.26'], ['B=2.26', 'C=0.0311'], ['TEST=10.51 B=2.26 C=0.0311 D=64001', 'TEST=10.52 B=2.27 C=0.0312 D=64002'],
                  ['B=2.25001'], ['B=2.25003'], ['B=2.25002', 'B=2.25001'], ['D=64000.1'], ['D=64000.3'], ['D=64001']):
        yield case('marks', act(marks=marks))
    yield case('marks-halted', act(marks=['B=2.26']), setup=())
    # The mark moves by at most one percent per update.
    for text in ('2.29', '2.295', '2.29501', '2.2951', '2.2952', '2.205', '2.2049', '2.2048', '3', '1'):
        yield case('step', act(marks=['B=' + text]))
    yield case('step-twice', act(marks=['B=3']), act(marks=['B=3'], when=T3))
    yield case('step-mark-1', act(marks=['C=1']), setup=('live TEST B C D', 'lane 2 1 1 1', 'last 2 1'))
    yield case('step-mark-49', act(marks=['C=1']), setup=('live TEST B C D', 'lane 2 1 49 49', 'last 2 49'))
    yield case('step-mark-150', act(marks=['C=1']), setup=('live TEST B C D', 'lane 2 1 150 150', 'last 2 150'))
    # The last trade alone moves the mark as well.
    yield case('last-moved', setup=('live TEST B C D', 'last 1 226000'))
    yield case('last-moved-far', setup=('live TEST B C D', 'last 1 300000'))
    yield case('last-zero', setup=('live TEST B C D', 'last 1 0'))
    yield case('last-zero-marked', act(marks=['B=2.26']), setup=('live TEST B C D', 'last 1 0'))
    yield case('last-large', setup=('live TEST B C D', 'last 1 9007199254740993'))
    # The daily band.
    for factor in (0, 1, 2, 3, 10):
        for text in ('2.25', '2.2501', '4.5', '4.50001', '4.50002', '6.75', '6.75001', '0.75', '0.74999', '1.125', '1.12499'):
            yield case('range-%d' % factor, act(swap('B', text)), setup=('live TEST B C D', 'range %d' % factor))
    yield case('range-external', act(external=swap('B', '4.6')), setup=('live TEST B C D', 'range 2'))
    yield case('range-mark', act(marks=['B=5', 'B=5']), setup=('live TEST B C D', 'range 2'))
    yield case('range-from-daily', act(swap('B', '3')), setup=('live TEST B C D', 'range 2', 'lane 1 0 400000 100000'))
    yield case('range-then-step', act(marks=['B=3', 'B=3']), setup=('live TEST B C D', 'range 2', 'lane 1 1 225000 100000'))
    yield case('all-warnings', act('B=9', ['B=9', 'B=9'], FULL), setup=('live TEST B C D', 'range 2'))
    yield case('invalid-and-missing', act(swap('B', '0'), (), swap('C', '0')))
    zero = ('live TEST B C D', 'last 1 0', 'last 2 0')
    yield case('three-invalid', act(swap('B', '0'), (), swap('B', '0')), setup=zero[:2])
    yield case('three-invalid-twice', act('TEST=10.5 B=0 C=0 D=1', (), 'TEST=0 B=0 C=0 D=0'), setup=zero)
    yield case('three-invalid-halted', act('TEST=10.5 B=0 C=0 D=1', (), 'TEST=0 B=0 C=0 D=0'), setup=zero[1:])
    yield case('mark-too-large-second', act(marks=['C=79228162514264337593543950335', 'B=79228162514264337593543950335 C=79228162514264337593543950335']))
    yield case('marks-large-middle', act(marks=['B=79228162514264337593543950335', 'B=2.26']))
    # Time between two updates.
    for when in (T0, T2, T3, '2026/100/39.000000000', '2026/101/0.000000000'):
        yield case('again', act(), act(swap('B', '2.26'), when=when))
    yield case('again-after-refusal', act(external=''), act(when=T0))
    yield case('again-year-end', act(when='2026/365/86398.000000000'), act(when='2027/1/0.499999999'))
    yield case('again-year-end', act(when='2026/365/86398.000000000'), act(when='2027/1/0.500000000'))
    yield case('too-soon-and-bad-text', act(), act(swap('B', 'x')))
    yield case('too-soon-and-missing', act(), act(external=''))
    # Names, rights and states.
    yield case('no-name', act(name=''))
    yield case('unknown-name', act(name='abc'))
    yield case('name-100', act(name='x*100'))
    yield case('name-101', act(name='x*101'))
    yield case('stranger', caller='other')
    yield case('stranger-bad-text', act(swap('B', 'x')), caller='other')
    yield case('granted', caller='A', setup=('live TEST B C D', 'grant 9'))
    yield case('granted-others', caller='A', setup=('live TEST B C D', 'grant ' + ' '.join(str(t) for t in range(23) if t != 9)))
    for state in (1, 2, 3):
        yield case('disabled-%d' % state, setup=('live TEST B C D', 'state %d' % state))
    yield case('star', setup=('live TEST B C D', 'star'))
    yield case('star-bad-text', act(swap('B', 'x')), setup=('live TEST B C D', 'star'))
    yield case('star-stranger', caller='other', setup=('live TEST B C D', 'star'))
    yield case('count-10000', act(many(10000)))
    yield case('count-10001', act(many(10001)))
    yield case('count-10001-marks', act(marks=[many(10001)]))
    yield case('count-10001-external', act(external=many(10001)))
    big = many(10001)
    for what, action in (('oracle', act(big)), ('marks', act(marks=[big])), ('external', act(external=big)),
                         ('lists', act(marks=[''] * 10001)), ('text', act(marks=[big], external=swap('B', 'x')))):
        yield case('star-count-' + what, action, setup=('star',))
        yield case('stranger-count-' + what, action, caller='other')
    yield case('count-lists-10000', act(marks=[''] * 10000))
    yield case('count-lists-10001', act(marks=[''] * 10001))
    yield case('unknown-name-count', act(big, name='abc'))
    yield case('disabled-count', act(big), setup=('state 1',))
    yield case('too-soon-count', act(), act(big))


VECTORS = list(vectors())


def brief(text):
    return text if len(text) < 2000 else '%d entries' % len(text.split())


def fields(vector, result):
    label, setup, caller, actions = vector
    shown = ['%s %s ~ %s ~ %s ~ %s' % (when, name or '""', brief(oracle) or '-', ('%d lists' % len(marks) if len(marks) > 3 else ' & '.join(brief(m) or '-' for m in marks) or 'none'), brief(external) or '-')
             for when, name, oracle, marks, external in actions]
    return (label, ', '.join(setup) or '-', caller, ' ;; '.join(shown)) + result


def derive(patches=None, safe=False, entry=DISPATCH, vectors=VECTORS):
    h = Exchange(patches)
    h.entry, h.gap = entry, COPIES.get(entry, 0)
    out = []
    for vector in vectors:
        try:
            result = h.run(vector)
        except (X.Halt, X.EvidenceError, X.Panicked, E.Panic, ValueError, IndexError, OverflowError) as err:
            if not safe:
                raise X.Halt('%s: %s %s' % (vector[0], type(err).__name__, err))
            result = ('halt', type(err).__name__, str(err).replace('\t', ' ').replace('\n', ' '))
        out.append(fields(vector, result))
    return out, h


def job(what):
    patches, entry = what
    rows, h = derive(patches, True, entry)
    return rows, h.records


def render(rows):
    head = ['# assets of xyz\t' + ' '.join('%s/%d/%s' % a for a in ASSETS),
            '# vector\tsetup\tcaller\ttime, DEX ~ oracle ~ marks ~ external, per action\tlast trades'
            '\tbefore: price:daily@time of the oracle, mark and external lane per asset | halted | last update'
            '\tstatus ~ warnings ~ the same after, per action']
    return '\n'.join(head + ['\t'.join(r) for r in rows]) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--write', action='store_true', help='rewrite oracle.tsv and bodies.tsv')
    args = ap.parse_args()
    failures = []
    for base, what in TABLES:
        at = IMG.offset(base + 4 * 2)
        print('table %#x[2] = %#x (%s)' % (base, base + int.from_bytes(IMG.blob[at:at + 4], 'little', signed=True), what))
    for va, want, what in ANCHORS:
        got = IMG.blob[IMG.offset(va):IMG.offset(va) + len(want) // 2].hex()
        print('bytes %#x %s %s' % (va, got, what))
        if got != want:
            failures.append('bytes at %#x' % va)
    rows, h = derive(safe=args.write)
    text, counts = render(rows), {}
    for r in rows:
        for part in r[6].split(' ;; '):
            key = part.split(' ')[0]
            counts[key] = counts.get(key, 0) + 1
        if args.write:
            print(' | '.join((r[0], r[1][:60], r[3][:150], r[6][:420])))
        if r[4] == 'halt':
            failures.append('%s halts: %s' % (r[0], r[6]))
    print('%d records: %s' % (len(rows), ', '.join('%s %d' % kv for kv in sorted(counts.items()))))
    covered = {}
    for va in h.vm.seen:
        start, end = IMG.fde(va)[:2]
        covered.setdefault((start, end), set()).add(va)
    lines = ['# start\tend\tsha256\tinstructions executed']
    for (start, end), seen in sorted(covered.items()):
        body = bytes(IMG.blob[IMG.offset(start):IMG.offset(start) + end - start])
        lines.append('%#x\t%#x\t%s\t%d' % (start, end, hashlib.sha256(body).hexdigest(), len(seen)))
    bodies = '\n'.join(lines) + '\n'
    print('steps %d; %d bodies ran (bodies.tsv)' % (h.vm.steps, len(covered)))
    with multiprocessing.Pool(JOBS) as pool:
        others = pool.map(job, [(p, DISPATCH) for p, _ in CONTROLS] + [(None, entry) for entry in COPIES], 1)
    for (patches, what), (other, _) in zip(CONTROLS, others):
        changed = [a[0] for a, b in zip(rows, other) if a != b]
        print('control %-20s %-64s %3d/%d records change (%s)' % (
            ' '.join('%#x:%02x->%02x' % (va, IMG.blob[IMG.offset(va)], byte) for va, byte in patches.items()),
            what, len(changed), len(rows), ', '.join(sorted(set(changed))[:4])))
        if not changed:
            failures.append('control %s not detected' % what)
    for entry, (other, records) in zip(COPIES, others[len(CONTROLS):]):
        same = other == rows
        print('dispatcher copy %#x: %s, %d log records' % (entry, 'the same %d records' % len(rows) if same else 'DIFFERENT', records))
        if not same:
            first = next((a, b) for a, b in zip(rows, other) if a != b)
            failures.append('copy %#x differs: %s' % (entry, first[1][0] + ' ' + first[1][6][:200]))
    for path, want in ((ORACLE, text), (BODIES, bodies)):
        if args.write:
            path.write_text(want)
        elif not path.exists() or path.read_text() != want:
            failures.append('%s differs from the re-derived one' % path.name)
        print('%s sha256 %s' % (path.name, hashlib.sha256(want.encode()).hexdigest()))
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: oracle.tsv re-derived from #115 bytes')


if __name__ == '__main__':
    main()
