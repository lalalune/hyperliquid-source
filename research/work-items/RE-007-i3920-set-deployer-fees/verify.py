#!/usr/bin/env python3
"""RE-007 #3920: run node #115 raw 13 (setDeployerFees) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector builds an exchange image, raw 13
action images (tag byte 13, coin -> {scale String, growth byte} map at +8) and a
caller, then runs the dispatcher 0x2c47660 from its entry until it returns, once
per action on the same image.

The image is that of RE-007-i3920-set-funding-values plus
  +0x60, +0x64, +0x68  block time (packed date i32, second u32, nanosecond u32)
  +0xb9a               chain byte
and, per DEX row:
  +0x3c0  fee states: insertion-ordered map, 48-byte entries (scale f64, mode +8,
          last change +0x10 as the block time, 0 for none, asset +0x28)
  +0x408  Star state tag: 1 << 63 | 1 for none

Fee states that exist before the first action are made by the target's own writers
0x448c930 (value, mode, time) and 0x448d090 (mode, clears the time).

The coin map is a ring of 56-byte elements (coin String, scale String, growth byte
+0x30) or one B-tree leaf (values of 32 bytes from +0, coins from +0x168).
Every FDE start in .text counts as real code; bodies.tsv pins what ran. Modelled:
the allocator, memcmp/bcmp, memcpy, memmove, memset and the panic slots.

The record is the result (byte +0, status word +0x10, the f64 of 0xf5 and 0xf6, the
text of 0xf0) and the fee states of every row in map order. All other bytes of the
image must be unchanged, and a rejection must change nothing.

    python3 research/work-items/RE-007-i3920-set-deployer-fees/verify.py [--write]
"""
import argparse
import datetime
import hashlib
import importlib.util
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


copies = load('RE-007-i3920-dispatcher-copies')
fund = load('RE-007-i3920-set-funding-values')
act, x, expand = fund.act, fund.x, fund.expand
ORACLE, BODIES = HERE / 'oracle.tsv', HERE / 'bodies.tsv'
NONE = 1 << 63
DISPATCH, SET, SET_MODE = 0x2c47660, 0x448c930, 0x448d090
USERS = fund.USERS

TABLES = [(0x60a7a8, 0x2c4778e, 'payload-stage'), (0x60a848, 0x2c494f8, 'body'),
          (0x5fe5ac, 0x29480f1, 'admission selection 0x2947ff0')]
ANCHORS = [
    (0x2c477d3, 0x2c66d00, 'payload arm: all coins to one row'),
    (0x2948101, 0x2c66d00, 'admission arm: the same'),
    (0x2c49558, 0x24a49d0, 'body: entry bound'),
    (0x2c495e4, 0x2c425d0, 'body: checks, then writes'),
    (0x2c428df, 0x36cb1b0, 'per entry: scale and growth mode'),
    (0x2c42a2f, 0x449d7f0, 'per entry: present fee state'),
    (0x2c4316c, SET, 'after the last entry: writer'),
]
DOUBLES = [(0x4564b0, 60.0, 'seconds between changes, other chains'), (0x4564b8, 2592000.0, 'the same, chain byte 3'),
           (0x459608, 3.0, 'largest scale without growth mode'), (0x4593e8, 10.0, 'bound with growth mode'),
           (0x458cd8, 30.0, 'number in the message')]
CONTROLS = [
    ({0x2c47816: 0x10}, 'permission action 17 -> 16 (0x2c47815)'),
    ({0x36cb1d0: 0x64}, 'scale text bound (0x36cb1cd)'),
    ({0x36cb3a0: 0x73}, 'scale 3 refused, ja -> jae (0x36cb3a0)'),
    ({0x36cb27d: 0x87}, 'scale 10 accepted, jae -> ja (0x36cb27c)'),
    ({0x2c4272a: 0x02}, 'long interval on chain 2 (0x2c42724)'),
    ({0x2c42a7f: 0x74}, 'blocked test jne -> je (0x2c42a7f)'),
    ({0x2c42a86: 0x01}, 'a blocked asset becomes disabled (0x2c42a84)'),
    ({0x2c42df0: 0x03}, 'blocked asset of the DEX not seen (0x2c42ded)'),
    ({0x2c42a17: 0x84}, 'Star test jne -> je (0x2c42a16)'),
    ({0x2c42ab3: 0x95}, 'first change waits, later ones do not, sete -> setne (0x2c42ab2)'),
    ({0x2c42c32: 0x72}, 'change at the deadline refused, jbe -> jb (0x2c42c32)'),
    ({0x2c43125: 0x02}, 'row stride 0x510 -> 0x210 (0x2c43121)'),
    ({0x448ca94: 0xeb}, 'default state kept, jne -> jmp (0x448ca94)'),
]


def flags(year):
    first = datetime.date(2000 + year % 400, 1, 1).weekday()
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return (6, 7, 1, 2, 3, 4, 5)[first] | (0 if leap else 8)


def stamp(spec):
    """'year/ordinal/second.nanos' -> the three words"""
    year, ordinal, rest = spec.split('/')
    second, nanos = rest.split('.')
    year = int(year)
    return (year << 13 | int(ordinal) << 4 | flags(year)) & 0xffffffff, int(second), int(nanos)


def show(words):
    date = words[0] - (1 << 32) if words[0] >> 31 else words[0]
    if date & 15 != flags(date >> 13):
        raise x.Halt('date word %#x' % words[0])
    return '%d/%d/%d.%09d' % (date >> 13, date >> 4 & 511, words[1], words[2])


MAIN = ('', 'main', 0, 'BTC ETH', '', '')
T0, T59, T60 = '2026/100/40.000000005', '2026/100/99.999999999', '2026/100/100.000000005'


def dex(name, assets, state=0, grants='', fees='', star=False):
    """fees: 'index=scale:mode[@time]' entries made in this order"""
    return (name, 'star' if star else 'hip3', state, assets, grants, fees)


STD = [MAIN, dex('abc', 'abc:A abc:B abc:C'), dex('xyz', 'xyz:A xyz:B')]


def case(label, actions, rows=None, caller='Z', chain=1, tree=False):
    """actions: (time, 'coin=scale:growth ...')"""
    if isinstance(actions, str):
        actions = [(T0, actions)]
    return (label, rows or STD, caller, chain, actions, tree)


TEXTS = ['0', '-0', '-0.0', '0.5', '1', '1.0', '2.9999999999', '3', '3.0', '3.0000000001', '9.9999999999', '10', '10.0', '10.5', '-0.0001',
         '1e0', '3e0', '1e1', '', 'x', 'NaN', 'inf', '1e400', '79228162514264337593543950336', '0.0*98', '0.0*99', 'x*101',
         '0.3333333333333333333333333333333', '2.9999999999999999999999999999', '9.9999999999999999999999999999']


def many(n, value):
    return ' '.join('abc:%04d=%s' % (i, value) for i in range(n))


def wide(n):
    return [MAIN, dex('abc', ' '.join('abc:%04d' % i for i in range(n)))]


def vectors():
    for growth in (0, 1):
        for text in TEXTS:
            yield case('text', 'abc:B=%s:%d' % (text, growth))
    yield case('two', 'abc:A=2:0 abc:C=5:1')
    yield case('default-alone', 'abc:A=1:0')
    yield case('default-second', 'abc:A=2:0 abc:B=1:0')
    yield case('tree', 'abc:A=2:0 abc:B=5:1', tree=True)
    yield case('tree-none', '', tree=True)
    yield case('second-refused', 'abc:A=2:0 abc:B=4:0')
    yield case('scale-before-coin', 'abc:A=4:0 abc:B=x:0')
    # The interval between two changes of one asset.
    for chain, times in ((0, (T59, T60)), (1, (T59, T60)), (2, (T59, T60)),
                         (3, (T60, '2026/130/40.000000004', '2026/130/40.000000005', '2026/130/39.999999999',
                              '2026/131/0.000000000'))):
        for time in times:
            yield case('change', [(T0, 'abc:A=2:0'), (time, 'abc:A=2.5:0')], chain=chain)
    yield case('change-year-end', [('2024/366/86399.500000000', 'abc:A=2:0'), ('2025/30/86399.499999999', 'abc:A=1:0')], chain=3)
    yield case('change-year-end', [('2024/366/86399.500000000', 'abc:A=2:0'), ('2025/30/86399.500000000', 'abc:A=1:0')], chain=3)
    yield case('change-last-day', [('262142/365/86390.000000000', 'abc:A=2:0'), ('262142/365/86399.999999998', 'abc:A=1:0')], chain=3)
    yield case('change-last-day', [('262142/365/86390.000000000', 'abc:A=2:0'), ('262142/365/86399.999999999', 'abc:A=1:0')], chain=3)
    yield case('change-earlier', [(T60, 'abc:A=2:0'), (T0, 'abc:A=2.5:0')])
    yield case('same-again', [(T0, 'abc:A=2:0'), (T59, 'abc:A=2:0'), (T60, 'abc:A=2.5:0')])
    yield case('same-again-late', [(T0, 'abc:A=2:0'), (T60, 'abc:A=2:0'), (T60, 'abc:A=2.5:0')])
    yield case('growth-only', [(T0, 'abc:A=2:0'), (T59, 'abc:A=2:1')])
    yield case('growth-only', [(T0, 'abc:A=2:0'), (T60, 'abc:A=2:1')])
    yield case('zero-sign', [(T0, 'abc:A=0:0'), (T59, 'abc:A=-0.0:0')])
    yield case('back-to-default', [(T0, 'abc:A=2:0'), (T60, 'abc:A=1:0'), (T60, 'abc:A=1:0')])
    yield case('other-asset-free', [(T0, 'abc:A=2:0'), (T59, 'abc:A=2:0 abc:B=2:0')])
    yield case('one-too-early', [(T0, 'abc:B=2:0'), (T59, 'abc:A=3:0 abc:B=3:0 abc:C=3:0')])
    # Modes 0 enabled, 1 disabled, 2 blocked.
    for value in ('1:0', '2:0', '2:1', '2.5:0', '1:1'):
        for state in ('2:0', '2:1', '2:2', '1:2'):
            yield case('from-%s' % state, 'abc:A=%s' % value, [MAIN, dex('abc', 'abc:A abc:B', fees='0=%s' % state)])
    yield case('blocked-with-time', 'abc:A=2:1', [MAIN, dex('abc', 'abc:A abc:B', fees='0=2:2@' + T0)])
    yield case('blocked-with-time', 'abc:A=2:0', [MAIN, dex('abc', 'abc:A abc:B', fees='0=2:2@' + T0)])
    yield case('blocked-with-time', [(T60, 'abc:A=2:0')], [MAIN, dex('abc', 'abc:A abc:B', fees='0=2:2@' + T0)])
    blocked = [MAIN, dex('abc', 'abc:A abc:B abc:C', fees='1=2:2'), dex('xyz', 'xyz:A')]
    yield case('sibling-blocked', 'abc:A=2:1', blocked)
    yield case('sibling-blocked', 'abc:A=2:0', blocked)
    yield case('sibling-blocked-last', 'abc:A=2:0 abc:C=2:1', blocked)
    yield case('sibling-unblocked-same-action', 'abc:A=2:1 abc:B=2:0', blocked)
    yield case('sibling-unblocked-before', [(T0, 'abc:B=2:0'), (T0, 'abc:A=2:1')], blocked)
    yield case('other-dex-blocked', 'xyz:A=2:1', blocked)
    yield case('sibling-blocked-and-too-early', 'abc:A=3:1',
               [MAIN, dex('abc', 'abc:A abc:B', fees='0=2:0@%s 1=1:2' % T0)])
    yield case('own-blocked-and-too-early', 'abc:A=3:1', [MAIN, dex('abc', 'abc:A', fees='0=2:2@%s' % T0)])
    yield case('star', 'abc:A=2:0', [MAIN, dex('abc', 'abc:A', star=True)])
    yield case('star-refused-scale', 'abc:A=4:0', [MAIN, dex('abc', 'abc:A', star=True)])
    yield case('star-stranger', 'abc:A=2:0', [MAIN, dex('abc', 'abc:A', star=True)], caller='B')
    yield case('no-entries', '')
    yield case('two-dexes', 'abc:A=2:0 xyz:A=2:0')
    yield case('main-then-dex', 'BTC=2:0 abc:A=2:0')
    yield case('second-dex', 'xyz:B=2:0')
    yield case('main', 'BTC=2:0')
    yield case('unknown-dex', 'qqq:A=2:0')
    yield case('unknown-coin', 'abc:Q=2:0')
    yield case('unknown-second-coin', 'abc:A=x:0 abc:Q=2:0')
    yield case('coin-100', 'abc:Y*96=2:0', [MAIN, dex('abc', 'abc:Y*96')])
    yield case('coin-101', 'abc:Y*97=2:0', [MAIN, dex('abc', 'abc:Y*97')])
    yield case('stranger', 'abc:A=2:0', caller='B')
    yield case('stranger-refused-scale', 'abc:A=4:0', caller='B')
    grants = ' '.join('%d:A' % t for t in range(23) if t != 17)
    yield case('granted', 'abc:A=2:0', [MAIN, dex('abc', 'abc:A', grants='17:A')], caller='A')
    yield case('granted-others', 'abc:A=2:0', [MAIN, dex('abc', 'abc:A', grants=grants)], caller='A')
    for state in (1, 2, 3):
        yield case('disabled-%d' % state, 'abc:A=2:0', [MAIN, dex('abc', 'abc:A', state)])
    yield case('reverse-records', 'abc:A=2:0 abc:B=2.1:0 abc:C=2.2:0', [MAIN, dex('abc', 'abc:C abc:B abc:A')])
    yield case('entries-40', many(40, '2:1'), wide(42))


VECTORS = list(vectors())


class Harness(fund.Harness):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.m.real = copies.Starts(image)
        statics = dict(image.relative())
        statics.update(self.m.memory.statics)
        self.m.memory.statics = statics

    def fee_map(self, at, entries, tree):
        if tree:
            leaf = self.zeroed(0x278, 8)
            for i, (coin, scale, growth) in enumerate(entries):
                self.string(leaf + 0x168 + 24 * i, coin)
                self.string(leaf + 32 * i, scale)
                self.put(leaf + 32 * i + 24, growth, 1)
            self.put(leaf + 0x272, len(entries), 2)
            values = (NONE, leaf if entries else 0, 0, len(entries))
        else:
            cap = len(entries) + 2 if entries else 0       # filled from the last slot, so it wraps
            head = cap - 1 if entries else 0
            ptr = self.zeroed(56 * cap, 8) if cap else 8
            for i, (coin, scale, growth) in enumerate(entries):
                element = ptr + 56 * ((head + i) % cap)
                self.string(element, coin)
                self.string(element + 24, scale)
                self.put(element + 48, growth, 1)
            values = (cap, ptr, head, len(entries))
        for j, value in enumerate(values):
            self.put(at + 8 * j, value)

    def fee_states(self, row):
        at = row + 0x3c0
        ptr, n, items = self.get(at + 8), self.get(at + 0x10), self.get(at + 0x30)
        if n != items:
            raise x.Halt('%d entries but %d table items' % (n, items))
        out = []
        for i in range(n):
            e = ptr + 48 * i
            words = [self.get(e + 0x10 + 4 * k, 4) for k in range(3)]
            out.append('%d=%016x:%d' % (self.get(e + 0x28), self.get(e), self.get(e + 8, 1))
                       + ('@' + show(words) if words[0] else ''))
        return ' '.join(out) or '-'

    def map_bytes(self, bases):
        """The heap bytes of the maps: entries, and the table (8-byte indices below its control bytes)."""
        out = set()
        for row in bases:
            cap, ptr, _, ctrl, mask = (self.get(row + 0x3c0 + 8 * j) for j in range(5))
            out.update(range(ptr, ptr + 48 * cap))
            if ctrl != fund.EMPTY_CTRL:
                out.update(range(ctrl - 8 * (mask + 1), ctrl + mask + 17))
        return out

    def setup(self, function, row, asset, scale, mode, when):
        out, at = self.zeroed(0x100), self.zeroed(16)
        for k, word in enumerate(when):
            self.put(at + 4 * k, word, 4)
        self.m.xmm[0] = struct.unpack('<Q', struct.pack('<d', scale))[0]
        self.m.run(function, {x.RDI: out, x.RSI: row, x.RDX: asset, x.RCX: mode, x.R8: at})
        if self.get(out, 2) != 0x1a2:
            raise x.Halt('setup status %#x' % self.get(out, 2))

    def run(self, vector):
        _, rows, caller, chain, actions, tree = vector
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        ctx = self.zeroed(0x4400)
        self.put(ctx + 0xb9a, chain, 1)
        table = self.zeroed(0x510 * len(rows), 8)
        owned, bases = set(range(ctx + 0x60, ctx + 0x6c)), []
        for i, (label, kind, state, assets, grants, fees) in enumerate(rows):
            row = table + 0x510 * i
            bases.append(row)
            coins = assets.split()
            ptr = self.zeroed(32 * len(coins), 8)
            for k, coin in enumerate(coins):
                self.string(ptr + 32 * k, expand(coin))
            for j, value in enumerate((len(coins), ptr, len(coins))):
                self.put(row + 8 * j, value)
            self.put(row + 0x50, i)
            self.put(row + 0x378, NONE if kind == 'main' else 0)
            self.put(row + 0x408, 0 if kind == 'star' else NONE | 1)
            self.put(row + 0x468, state, 1)
            schema = self.zeroed(0xb0, 8)
            self.put(row + 0x4a0, schema)
            self.string(schema, act.expand(label or '""'))
            pairs = sorted((int(g.split(':')[0]), [g.split(':')[1]]) for g in grants.split())
            self.ring(schema + 0x50, None, pairs)
            self.m.memory.put_bytes(schema + 0x70, USERS['Z'])
            for j, value in enumerate((0, 8, 0, fund.EMPTY_CTRL, 0, 0, 0) + fund.KEYS):
                self.put(row + 0x3c0 + 8 * j, value)
            owned.update(range(row + 0x3c0, row + 0x3f8))
            for fee in fees.split():
                fee, _, when = fee.partition('@')
                index, rest = fee.split('=')
                scale, mode = rest.split(':')
                asset = i * 10000 + int(index)
                self.setup(SET, row, asset, float(scale), 1 if not when and mode != '1' else int(mode), stamp(when or T0))
                if not when:        # the second writer clears the time
                    if mode == '1':
                        self.setup(SET_MODE, row, asset, 0.0, 0, (0, 0, 0))
                    self.setup(SET_MODE, row, asset, 0.0, int(mode), (0, 0, 0))
        for j, value in enumerate((len(rows), table, len(rows))):
            self.put(ctx + 0x7c0 + 8 * j, value)
        first, size = x.HEAP_BASE + 0x40, self.top - x.HEAP_BASE - 0x40
        results = [' / '.join(self.fee_states(row) for row in bases)]
        for when, entries in actions:
            for k, word in enumerate(stamp(when)):
                self.put(ctx + 0x60 + 4 * k, word, 4)
            parsed = []
            for entry in entries.split():
                coin, rest = entry.split('=', 1)
                scale, growth = rest.rsplit(':', 1)
                parsed.append((expand(coin), expand(scale), int(growth)))
            action = self.zeroed(0xa0, 8)
            self.put(action, 13, 1)
            self.fee_map(action + 8, sorted(parsed), tree)
            who = self.zeroed(0x18)
            self.m.memory.put_bytes(who, USERS[caller])
            out = self.zeroed(0x100)
            before = bytes(self.m.memory.bytes_at(first, size))
            listed = ' / '.join(self.fee_states(row) for row in bases)
            maps = owned | self.map_bytes(bases)
            self.m.run(DISPATCH, {x.RDI: out, x.RSI: ctx, x.RDX: who, x.RCX: action})
            after = bytes(self.m.memory.bytes_at(first, size))
            tag = self.get(out, 1)
            if tag == 0xe:
                result = '0xe'
            elif tag == 0xf:
                status = self.get(out + 0x10, 2)
                result = '0xf:%#x' % status
                if status == 0xf0:
                    result += ' ' + self.m.memory.bytes_at(self.get(out + 0x20), self.get(out + 0x28)).decode()
                elif status in (0xf5, 0xf6):
                    result += ' %s' % struct.unpack('<d', self.m.memory.bytes_at(out + 0x18, 8))
            else:
                raise x.Halt('result byte %#x' % tag)
            now = ' / '.join(self.fee_states(row) for row in bases)
            moved = {first + k for k in range(size) if before[k] != after[k]}
            if tag != 0xe and (moved or now != listed):
                raise x.Halt('a rejection changed bytes')
            if not moved <= maps:
                raise x.Halt('bytes outside the fee states changed')
            results.append('%s -> %s' % (result, now if now != listed else '='))
        return '; '.join(results)


def check_static(image, failures):
    blob, relative = image.blob, image.relative()
    for va, want, what in ANCHORS:
        raw = bytes(blob[image.offset(va):image.offset(va) + 6])
        if raw[0] == 0xe8:
            got = va + 5 + int.from_bytes(raw[1:5], 'little', signed=True)
        else:
            got = relative.get(va + 6 + int.from_bytes(raw[2:6], 'little', signed=True)) if raw[:2] == b'\xff\x15' else 0
        print('anchor %#x call %#x %s' % (va, got, what))
        if got != want:
            failures.append('anchor %#x: %#x != %#x' % (va, got, want))
    for base, want, what in TABLES:
        at = image.offset(base + 4 * 13)
        got = base + int.from_bytes(blob[at:at + 4], 'little', signed=True)
        print('table %#x[13] = %#x (%s)' % (base, got, what))
        if got != want:
            failures.append('table %#x entry 13 is %#x' % (base, got))
    for at, want, what in DOUBLES:
        got = struct.unpack('<d', blob[image.offset(at):image.offset(at) + 8])[0]
        print('f64 %#x = %s (%s)' % (at, got, what))
        if got != want:
            failures.append('f64 at %#x' % at)


def fmt_rows(rows):
    return '; '.join('%s,%s,%d,%s,%s,%s' % (n or '""', k, s, a.replace(' ', '+') or '-', g.replace(' ', '+') or '-',
                                            f.replace(' ', '+') or '-') for n, k, s, a, g, f in rows)


def derive(image, patches=None, safe=False, vectors=VECTORS):
    h = Harness(image, patches)
    out = []
    for vector in vectors:
        label, rows, caller, chain, actions, tree = vector
        try:
            result = h.run(vector)
        except (x.Halt, x.EvidenceError, x.Panicked) as err:
            if not safe:
                raise type(err)('%s: %s' % (label, err))
            result = 'halt: %s' % err
        out.append((label, fmt_rows(rows), caller, str(chain), '; '.join('%s %s' % a for a in actions),
                    'tree' if tree else 'ring', result))
    return out, h


def render(rows):
    users = ['# user\t%s\t%s' % (name, USERS[name].hex()) for name in 'ABZ']
    head = ('# vector\trows (name,kind,disabled byte,coins,sub-deployers,fee states made before)\tcaller\tchain byte'
            '\ttime coin=scale:growth entries, per action\tmap'
            '\tasset=f64 bits:mode[@last change] per row before; then result -> the same after, per action')
    return '\n'.join(users + ['# deployer of every row\tZ', head] + ['\t'.join(r) for r in rows]) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--target', default=str(x.BINARY))
    ap.add_argument('--write', action='store_true', help='rewrite oracle.tsv and bodies.tsv')
    args = ap.parse_args()
    try:
        image = x.load_image(args.target)
    except x.EvidenceError as err:
        sys.exit('refusing input: %s' % err)
    failures = []
    check_static(image, failures)
    rows, h = derive(image)
    text = render(rows)
    counts = {}
    for r in rows:
        for part in r[6].split('; ')[1:]:
            key = part.split(' ')[0]
            counts[key] = counts.get(key, 0) + 1
        if args.write:
            print(' | '.join((r[0], r[4][:90], r[6][:200])))
    print('%d records: %s' % (len(rows), ', '.join('%s %d' % kv for kv in sorted(counts.items()))))
    lines = ['# start\tend\tsha256\tinstructions executed']
    covered = {}
    for va in h.m.seen:
        start, end = image.fde(va)[:2]
        covered.setdefault((start, end), set()).add(va)
    for (start, end), seen in sorted(covered.items()):
        body = bytes(image.blob[image.offset(start):image.offset(start) + end - start])
        lines.append('%#x\t%#x\t%s\t%d' % (start, end, hashlib.sha256(body).hexdigest(), len(seen)))
    bodies = '\n'.join(lines) + '\n'
    print('steps %d; %d bodies ran (bodies.tsv)' % (h.m.steps, len(covered)))
    for patches, what in CONTROLS:
        other, _ = derive(image, patches, safe=True)
        changed = [a[0] for a, b in zip(rows, other) if a != b]
        print('control %-20s %-52s %3d/%d records change%s' % (
            ' '.join('%#x:%02x->%02x' % (va, image.blob[image.offset(va)], byte) for va, byte in list(patches.items())[:1]),
            what, len(changed), len(rows), (' (' + ', '.join(changed[:3]) + ')') if changed else ''))
        if not changed:
            failures.append('control %s not detected' % what)
    for entry, (_, gap) in copies.COPIES.items():
        own = sys.modules[__name__]
        other, _ = copies.derive(own, image, entry, gap)
        same = other == rows
        print('dispatcher copy %#x: %s' % (entry, 'the same %d records' % len(rows) if same else 'DIFFERENT'))
        if not same:
            failures.append('copy %#x differs' % entry)
    for path, want in ((ORACLE, text), (BODIES, bodies)):
        if args.write:
            path.write_text(want, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != want:
            failures.append('%s differs from the re-derived one' % path.name)
        print('%s sha256 %s' % (path.name, hashlib.sha256(want.encode()).hexdigest()))
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: oracle.tsv re-derived from #115 bytes')


if __name__ == '__main__':
    main()
