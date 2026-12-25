#!/usr/bin/env python3
"""RE-007 #3920: run node #115 raw 8, 9 and 10 (setFundingMultipliers, setFundingInterestRates,
setFundingClamps) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector builds an exchange image, action
images (tag byte, coin -> text map at +8) and a caller, then runs the dispatcher
0x2c47660 from its entry until it returns, once per action on the same image.

Exchange fields the arms read (offsets from the dispatcher's second argument):
  +0x7c0   DEX rows (cap, ptr, len), 0x510 bytes each, as in RE-007-i3920-set-margin-modes
  +0x3ac0  per-DEX funding records (cap, ptr, len), 0x200 bytes each, with three
           insertion-ordered maps of 0x48 bytes at +0x60, +0xa8 and +0xf0

The coin map is a ring of 48-byte elements (coin String, value String) or one
B-tree leaf. Real code: every body in BODIES. Modelled: the allocator, memcmp/bcmp,
memcpy, memmove, memset and the panic slots.

The record is the result (byte +0, status word +0x10, text of a 0xf0) and the
entries (asset, bits of the f64) of the three maps of every DEX in map order.
Rows, schemas and the other bytes of the funding records must be unchanged,
and a rejection must change nothing.

    python3 research/work-items/RE-007-i3920-set-funding-values/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MODES = ROOT / 'research' / 'work-items' / 'RE-007-i3920-set-margin-modes' / 'verify.py'
_spec = importlib.util.spec_from_file_location('set_margin_modes', MODES)
modes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(modes)
act, ins, x, expand, fmt_rows = modes.act, modes.ins, modes.x, modes.expand, modes.fmt_rows

ORACLE = HERE / 'oracle.tsv'
NONE = 1 << 63
DISPATCH = modes.DISPATCH
EMPTY_CTRL = 0x450150           # 16 bytes of 0xff, the control group of an empty hash table
KEYS = (0x0706050403020100, 0x0f0e0d0c0b0a0908)
MEMSET = 0x64df750

BODIES = {
    0x2c47660: (0x2c4d2e9, 'deploy dispatcher'),
    0x2c66730: (0x2c66a1d, 'coin keys to one row (String value)'),
    0x236fc70: (0x236ff64, 'collect the map keys'),
    0x2c66560: (0x2c6672e, 'row of one coin'),
    0x43cd290: (0x43cd582, "':' char searcher next_match"),
    0x446af70: (0x446b06e, 'row by name (GOT 0x64e6a68)'),
    0x421a8b0: (0x421a9cc, 'asset word by coin (GOT 0x64e69b8)'),
    0x44e0810: (0x44e0b5a, 'status drop'),
    0x469e170: (0x469e2d2, 'sub-deployer membership'),
    0x4552d70: (0x4553089, 'ring rank binary search'),
    0x24a5370: (0x24a53e3, 'entry bound'),
    0x2471fd0: (0x24720c8, 'drop of a B-tree map'),
    0x2440700: (0x2440aaa, 'B-tree map into_iter next'),
    0x24fa670: (0x24fa783, 'drop of the ring entries'),
    0x2c43530: (0x2c43ef0, 'values to pairs and apply'),
    0x2c4faf0: (0x2c4fcc3, 'coin to asset word'),
    0x2c94f00: (0x2c9524a, 'status drop'),
    0x42320d0: (0x423241a, 'status drop'),
    0x24a7c50: (0x24a7c63, 'Display of &str'),
    0x2b6d730: (0x2b6d8ae, 'map insert: key hash'),
    0x26f2ad0: (0x26f2e87, 'map insert: probe and store'),
    0x2b41610: (0x2b417e7, 'SipHash write'),
    0x3edf7c0: (0x3edff61, 'hash table reserve_rehash'),
    0x3ddd030: (0x3ddd0d2, 'reserve of the entry vector'),
    0x43bbbf0: (0x43bbc54, 'RawVec grow_one (pairs)'),
    0x43bd550: (0x43bd639, 'RawVec finish_grow'),
    0x43099f0: (0x4309be6, 'decimal from text (GOT 0x64e4e60)'),
    0x5c44b40: (0x5c44ddd, 'decimal to f64 (GOT 0x64e4e68)'),
    0x141e3a0: (0x141e538, 'format!'),
    0x141e8f0: (0x141e951, 'String write_str'),
    0x167fa70: (0x167fe99, 'Formatter::pad'),
    0x167c730: (0x167c8a9, 'power-of-ten step of f64 from_str'),
    0x1680500: (0x16806c0, 'fmt::write'),
    0x16822e0: (0x16827b6, 'f64 from_str (GOT 0x64e1f40)'),
    0x16876b0: (0x1687c2a, 'slow path of f64 from_str'),
    0x231dc90: (0x231dd79, 'RawVec finish_grow (key list)'),
    0x231dfc0: (0x231e04a, 'RawVec reserve (key list)'),
    0x238b800: (0x238ba17, 'B-tree map keys next'),
    0x5c424a0: (0x5c424f0, 'exact decimal reader'),
    0x5c42540: (0x5c42633, 'exact decimal reader'),
    0x5c42710: (0x5c4286a, 'exact decimal reader'),
    0x5c43870: (0x5c438b6, 'exact decimal reader'),
    0x5c439d0: (0x5c439e3, 'exact decimal reader'),
    0x5c422c0: (0x5c422d1, 'exact decimal reader'),
    0x5c42330: (0x5c42373, 'exact decimal reader'),
    0x5c42380: (0x5c423cc, 'exact decimal reader'),
    0x5c424f0: (0x5c42533, 'exact decimal reader'),
    0x5c42870: (0x5c4294d, 'exact decimal reader'),
    0x5c42950: (0x5c429e6, 'exact decimal reader'),
    0x5c42b60: (0x5c42c38, 'exact decimal reader'),
    0x5c42c40: (0x5c42cd2, 'exact decimal reader'),
    0x5c42ce0: (0x5c42db0, 'exact decimal reader'),
    0x5c42f90: (0x5c4303c, 'exact decimal reader'),
    0x5c43970: (0x5c439b2, 'exact decimal reader'),
    0x5c439c0: (0x5c439c5, 'exact decimal reader'),
    0x5c43ae0: (0x5c43af3, 'exact decimal reader'),
    0x5c43b40: (0x5c43bf9, 'exact decimal reader'),
    0x5c43c60: (0x5c4420d, 'exact decimal reader'),
    0x5c44210: (0x5c442e2, 'decimal from f64 (GOT 0x64e95c0)'),
    0x5c45b60: (0x5c45bce, 'exact decimal reader'),
    0x63efe40: (0x63efeb1, 'round'),
    0x63efec0: (0x63eff7e, 'u128 division'),
    0x63f0080: (0x63f00c6, 'powi'),
    0x63f00d0: (0x63f0154, 'u128 to f64'),
    0x63f0160: (0x63f0208, 'i128 to f64'),
}
GOT_REAL = {
    0x64df720: 0x167fa70, 0x64e1e98: 0x46f8d0,   # the second one is a data table of the decimal reader
    0x63f3d68: 0x141e8f0, 0x64df6e8: 0x141e3a0, 0x64df6f0: 0x1680500, 0x64dfaf8: 0x63efec0,
    0x64e0048: 0x16876b0, 0x64e1888: 0x63f0160, 0x64e1890: 0x63efe40, 0x64e1f40: 0x16822e0,
    0x64e4e60: 0x43099f0, 0x64e4e68: 0x5c44b40, 0x64e61e8: 0x63f00d0, 0x64e6380: 0x3edf7c0,
    0x64e6590: 0x43bbbf0, 0x64e69b8: 0x421a8b0, 0x64e6a68: 0x446af70, 0x64e7460: 0x63f0080,
    0x64e95c0: 0x5c44210,
}
ACTIONS = {8: 'setFundingMultipliers', 9: 'setFundingInterestRates', 10: 'setFundingClamps'}
TABLES = [(0x60a7a8, (0x2c476ae,) * 3, 'payload-stage'),
          (0x60a848, (0x2c49967, 0x2c48c28, 0x2c497e8), 'body'),
          (0x5fe5ac, (0x2948038,) * 3, 'admission selection 0x2947ff0')]
ANCHORS = [
    (0x2c476f3, 'call', 0x2c66730, 'payload arm: all coins to one row'),
    (0x2948048, 'call', 0x2c66730, 'admission arm: the same'),
    (0x2c499c9, 'call', 0x24a5370, 'raw 8 body: entry bound'),
    (0x2c49a59, 'call', 0x2c43530, 'raw 8 body: selector edx = 0'),
    (0x2c48c8a, 'call', 0x24a5370, 'raw 9 body: entry bound'),
    (0x2c48d1d, 'call', 0x2c43530, 'raw 9 body: selector edx = 1'),
    (0x2c4984a, 'call', 0x24a5370, 'raw 10 body: entry bound'),
    (0x2c498dd, 'call', 0x2c43530, 'raw 10 body: selector edx = 2'),
]
TEXTS = [(0x431a82, b'Invalid funding '), (0x60e2b4, b'multiplier'), (0x60e2be, b'interest rate'), (0x60e2cb, b'clamp')]
BOUNDS = [(0x60f958, (10.0, 0.01, 0.01), 'largest value'), (0x60f970, (0.0, -0.01, 0.0), 'smallest value')]

CONTROLS = [
    ({0x2c43750: 0x66}, 'value text bound 100 -> 101 (0x2c4374d)'),
    ({0x2c437e4: 0x86}, 'largest value itself refused, jb -> jbe (0x2c437e3)'),
    ({0x2c437f6: 0x86}, 'smallest value itself refused, jb -> jbe (0x2c437f5)'),
    ({0x2c437ec: 0x78}, 'smallest-value table 0x60f970 -> 0x60f968 (0x2c437e9)'),
    ({0x2c43d86: 0xa8}, 'map base +0x60 -> +0xa8 (0x2c43d82)'),
    ({0x2c43d81: 0x08}, 'funding record stride 0x200 -> 0x100 (0x2c43d7e)'),
    ({0x2c43855: 0x90, 0x2c43856: 0x90, 0x2c43857: 0x90, 0x2c43858: 0x90, 0x2c43859: 0x90, 0x2c4385a: 0x90},
     'value of the pair not stored (0x2c43855)'),
    ({0x2c43da1: 0x20}, 'apply skips every second pair (0x2c43d9e)'),
    ({0x2c6688e: 0x75}, 'one-row compare je -> jne (0x2c6688e)'),
]

USERS = ins.USERS
MAIN = ('', 'main', 0, 'BTC ETH', '')


def dex(name, assets, state=0, grants=''):
    """name spec, kind, disabled byte, coins, 'action:user' grants"""
    return (name, 'hip3', state, assets, grants)


STD = [MAIN, dex('abc', 'abc:A abc:B abc:C'), dex('xyz', 'xyz:A xyz:B')]


def case(label, actions, rows=None, caller='Z', tree=False):
    """actions: list of (raw, 'coin=text ...'); a text spec 'a*n' repeats the last character of a"""
    if isinstance(actions, tuple):
        actions = [actions]
    return (label, rows or STD, caller, actions, tree)


# One text of each form that the decimal reader or the bounds treat differently.
SHARED = ['0', '-0', '-0.0', '0.01', '0.0100', '0.0099999999999999999999', '0.010000000000000000000001',
          '-0.01', '-0.0100000001', '-0.0099', '1e-2', '1E-2', '1e-40', '-1e-40', '0.0000125', '0.00333333333333333333']
ONLY_8 = ['1', '10', '10.0', '10.0000001', '9.9999999999999999999999999999', '1e0', '1e1', '.5', '5.', '+1', '+', '-', '.', '', '1.5',
          'x', '1x', 'NaN', 'inf', '-inf', '1_0', '1__0', '_1', '1_', '0.1', '1.23456789', '7.000', '0x1', '1,5', '1e', '1e+0', '1e400',
          '0.3333333333333333333333333333333', '1.0000000000000000000000000001', '1.00000000000000000000000000005',
          '79228162514264337593543950335', '79228162514264337593543950336', '1*100', '0.0*98', '0.0*99', '0.0*97', 'x*101']


def many(n, text, name='abc', first=0):
    return ' '.join('%s:%04d=%s' % (name, i, text) for i in range(first, first + n))


def wide(n):
    return [MAIN, dex('abc', ' '.join('abc:%04d' % i for i in range(n)))]


def vectors():
    for raw in ACTIONS:
        for text in SHARED + (ONLY_8 if raw == 8 else ['1', '', 'x']):
            yield case('%d-text' % raw, (raw, 'abc:B=%s' % text))
    for raw in ACTIONS:
        ok = '0.001'
        yield case('%d-two' % raw, (raw, 'abc:A=%s abc:C=0.002' % ok))
        yield case('%d-second-dex' % raw, (raw, 'xyz:B=%s' % ok))
        yield case('%d-tree' % raw, (raw, 'abc:A=%s abc:B=0.002' % ok), tree=True)
        yield case('%d-replace' % raw, [(raw, 'abc:C=0.001 abc:B=0.002'), (raw, 'abc:A=0.003 abc:B=0.004')])
        yield case('%d-last-refused' % raw, [(raw, 'abc:C=0.001'), (raw, 'abc:A=0.003 abc:B=0.004 abc:C=11')])
    yield case('three-actions', [(8, 'abc:A=1.5'), (9, 'abc:A=-0.0001'), (10, 'abc:A=0.0005'), (8, 'xyz:A=0')])
    yield case('first-text-first', (8, 'abc:A=11 abc:B=x'))
    yield case('first-text-first-2', (8, 'abc:A=x abc:B=11'))
    yield case('no-entries', (8, ''))
    yield case('no-entries-tree', (9, ''), tree=True)
    yield case('two-dexes', (8, 'abc:A=1 xyz:A=1'))
    yield case('main-then-dex', (8, 'BTC=1 abc:A=1'))
    yield case('main', (8, 'BTC=1'))
    yield case('main-stranger', (8, 'BTC=1'), caller='B')
    yield case('unknown-dex', (8, 'qqq:A=1'))
    yield case('unknown-coin', (8, 'abc:Q=1'))
    yield case('unknown-coin-refused-text', (8, 'abc:Q=x'))
    yield case('unknown-second-coin', (8, 'abc:A=1 abc:Q=1'))
    yield case('coin-100', (8, 'abc:Y*96=1'), [MAIN, dex('abc', 'abc:Y*96')])
    yield case('coin-101', (8, 'abc:Y*97=1'), [MAIN, dex('abc', 'abc:Y*97')])
    yield case('stranger', (8, 'abc:A=1'), caller='B')
    yield case('stranger-refused-text', (8, 'abc:A=x'), caller='B')
    for raw, tag in ((8, 15), (9, 18), (10, 22)):
        grants = ' '.join('%d:A' % t for t in range(23) if t != tag)
        yield case('%d-granted' % raw, (raw, 'abc:A=0'), [MAIN, dex('abc', 'abc:A', grants='%d:A' % tag)], caller='A')
        yield case('%d-granted-others' % raw, (raw, 'abc:A=0'), [MAIN, dex('abc', 'abc:A', grants=grants)], caller='A')
    for state in (1, 2, 3):
        yield case('disabled-%d' % state, (9, 'abc:A=0'), [MAIN, dex('abc', 'abc:A', state)])
    yield case('disabled-stranger', (9, 'abc:A=0'), [MAIN, dex('abc', 'abc:A', 1)], caller='B')
    yield case('other-dex-disabled', (9, 'abc:A=0'), [MAIN, dex('abc', 'abc:A'), dex('xyz', 'xyz:A', 1)])
    yield case('reverse-records', (8, 'abc:A=1 abc:B=2 abc:C=3'), [MAIN, dex('abc', 'abc:C abc:B abc:A')])
    yield case('entries-70', [(8, many(40, '1', first=30)), (8, many(60, '2'))], wide(71))
    yield case('entries-40-last-refused', (8, many(39, '1') + ' abc:0039=10.1'), wide(40))


VECTORS = list(vectors())


class Machine(x.Machine):
    def step(self, row):
        # 0x63f0186 (integer to f64) runs bsr on a zero high word and discards
        # the result by cmov. ZF is defined; the destination is left as poison.
        if row.op == 'bsr' and self.get(row.b, row.width) == 0:
            self.put(row.a, row.width, x.POISON)
            self.zf = True
            self.unsupported_flags.discard('zf')
            self.unsupported_flags.update(('cf', 'of', 'sf', 'pf'))
            return row.next
        return super().step(row)


class Harness(act.Harness):
    def __init__(self, image, patches=None):
        self.image = image
        self.m = Machine(image, patches)
        self.m.real = frozenset(BODIES)
        relative = image.relative()
        for slot, target in GOT_REAL.items():
            if relative.get(slot) != target:
                raise x.EvidenceError('GOT %#x does not relocate to %#x' % (slot, target))
            self.m.memory.statics[slot] = target
        self.m.slots = {}
        hooks = {slot: getattr(self, name) for slot, name in ins.SLOTS.items()}
        hooks[MEMSET] = self.memset
        for k, (slot, hook) in enumerate(sorted(hooks.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = hook
        self.events, self.sizes = [], {}

    def memset(self, m):
        dst, byte, n = m.regs[x.RDI], m.regs[x.RSI] & 0xff, m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, bytes([byte]) * n)
        m.regs[x.RAX] = dst

    def text_map(self, at, entries, tree):
        if tree:
            if len(entries) > 11:
                raise x.Halt('one-leaf B-tree only')
            # Leaf: coin Strings at +8, value Strings at +0x110, length u16 at +0x21a.
            leaf = self.zeroed(0x220, 8)
            for i, (coin, text) in enumerate(entries):
                self.string(leaf + 8 + 24 * i, coin)
                self.string(leaf + 0x110 + 24 * i, text)
            self.put(leaf + 0x21a, len(entries), 2)
            values = (NONE, leaf if entries else 0, 0, len(entries))
        else:
            cap = len(entries) + 2 if entries else 0       # filled from the last slot, so it wraps
            head = cap - 1 if entries else 0
            ptr = self.zeroed(48 * cap, 8) if cap else 8
            for i, (coin, text) in enumerate(entries):
                element = ptr + 48 * ((head + i) % cap)
                self.string(element, coin)
                self.string(element + 24, text)
            values = (cap, ptr, head, len(entries))
        for j, value in enumerate(values):
            self.put(at + 8 * j, value)

    def read_maps(self, record):
        out = []
        for selector in range(3):
            at = record + 0x60 + 0x48 * selector
            ptr, n, items = self.get(at + 8), self.get(at + 0x10), self.get(at + 0x30)
            if n != items:
                raise x.Halt('%d entries but %d table items' % (n, items))
            out.append(' '.join('%d=%016x' % (self.get(ptr + 24 * i + 8), self.get(ptr + 24 * i + 16)) for i in range(n)))
        return '|'.join(v or '-' for v in out)

    def run(self, vector):
        _, rows, caller, actions, tree = vector
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        ctx = self.zeroed(0x4400)
        table = self.zeroed(0x510 * len(rows), 8)
        for i, (label, kind, state, assets, grants) in enumerate(rows):
            row = table + 0x510 * i
            coins = assets.split()
            ptr = self.zeroed(32 * len(coins), 8)
            for k, coin in enumerate(coins):
                self.string(ptr + 32 * k, expand(coin))
            for j, value in enumerate((len(coins), ptr, len(coins))):
                self.put(row + 8 * j, value)
            self.put(row + 0x50, i)
            self.put(row + 0x378, NONE if kind == 'main' else 0)
            self.put(row + 0x468, state, 1)
            schema = self.zeroed(0xb0, 8)
            self.put(row + 0x4a0, schema)
            self.string(schema, act.expand(label or '""'))
            pairs = sorted((int(g.split(':')[0]), [g.split(':')[1]]) for g in grants.split())
            self.ring(schema + 0x50, None, pairs)
            self.m.memory.put_bytes(schema + 0x70, USERS['Z'])
        for j, value in enumerate((len(rows), table, len(rows))):
            self.put(ctx + 0x7c0 + 8 * j, value)
        records = self.zeroed(0x200 * len(rows), 8)
        owned = set()
        for i in range(len(rows)):
            for selector in range(3):
                at = records + 0x200 * i + 0x60 + 0x48 * selector
                for j, value in enumerate((0, 8, 0, EMPTY_CTRL, 0, 0, 0) + KEYS):
                    self.put(at + 8 * j, value)
                owned.update(range(at, at + 0x38))
        for j, value in enumerate((len(rows), records, len(rows))):
            self.put(ctx + 0x3ac0 + 8 * j, value)
        first, size = x.HEAP_BASE + 0x40, self.top - x.HEAP_BASE - 0x40
        results = []
        for raw, entries in actions:
            pairs = sorted((expand(c), expand(t)) for c, t in (e.split('=', 1) for e in entries.split()))
            action = self.zeroed(0xa0, 8)
            self.put(action, raw, 1)
            self.text_map(action + 8, pairs, tree)
            who = self.zeroed(0x18)
            self.m.memory.put_bytes(who, USERS[caller])
            out = self.zeroed(0x100)
            before = bytes(self.m.memory.bytes_at(first, size))
            listed = [self.read_maps(records + 0x200 * i) for i in range(len(rows))]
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
            else:
                raise x.Halt('result byte %#x' % tag)
            moved = {first + k for k in range(size) if before[k] != after[k]}
            now = [self.read_maps(records + 0x200 * i) for i in range(len(rows))]
            if not moved <= owned or (tag != 0xe and (moved or now != listed)):
                raise x.Halt('bytes outside the three maps changed')
            results.append(result)
        return '; '.join(results), '; '.join(now)


def check_static(image, failures):
    blob = image.blob
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if e != end:
            failures.append('%s %#x FDE end %#x != %#x' % (role, start, e, end))
        body = bytes(blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-44s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    for va, _, want, what in ANCHORS:
        raw = bytes(blob[image.offset(va):image.offset(va) + 5])
        got = va + 5 + int.from_bytes(raw[1:5], 'little', signed=True) if raw[0] == 0xe8 else 0
        print('anchor %#x call %#x %s' % (va, got, what))
        if got != want:
            failures.append('anchor %#x: %#x != %#x' % (va, got, want))
    for base, want, what in TABLES:
        at = image.offset(base + 4 * 8)
        got = tuple(base + d for d in struct.unpack('<3i', blob[at:at + 12]))
        print('table %#x[8..10] = %s (%s)' % (base, ' '.join('%#x' % g for g in got), what))
        if got != want:
            failures.append('table %#x entries 8..10' % base)
    for base, want, what in BOUNDS:
        at = image.offset(base)
        got = struct.unpack('<3d', blob[at:at + 24])
        print('bounds %#x %s (%s)' % (base, got, what))
        if got != want:
            failures.append('bounds at %#x' % base)
    for at, text in TEXTS:
        got = bytes(blob[image.offset(at):image.offset(at) + len(text)])
        print('string %#x %r' % (at, got.decode('latin-1')))
        if got != text:
            failures.append('string at %#x differs' % at)


def derive(image, patches=None, safe=False):
    h = Harness(image, patches)
    out = []
    for vector in VECTORS:
        label, rows, caller, actions, tree = vector
        try:
            result, after = h.run(vector)
        except (x.Halt, x.EvidenceError, x.Panicked) as err:
            if not safe:
                raise type(err)('%s: %s' % (label, err))
            result, after = 'halt: %s' % err, '-'
        out.append((label, fmt_rows(rows), caller, '; '.join('%d %s' % a for a in actions),
                    'tree' if tree else 'ring', result, after))
    return out, h


def render(rows):
    users = ['# user\t%s\t%s' % (name, USERS[name].hex()) for name in 'ABZ']
    head = ('# vector\trows (name,kind,disabled byte,coins,sub-deployers)\tcaller\traw coin=text entries, per action\tmap'
            '\tresults\tasset=f64 bits after, per row: multipliers|interest rates|clamps')
    return '\n'.join(users + ['# deployer of every row\tZ', head] + ['\t'.join(r) for r in rows]) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--target', default=str(x.BINARY))
    ap.add_argument('--write', action='store_true', help='rewrite oracle.tsv')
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
        for result in r[5].split('; '):
            counts[result] = counts.get(result, 0) + 1
        if args.write:
            print(' | '.join((r[0], r[3][:60], r[5][:60], r[6][:80])))
    print('%d records: %s' % (len(rows), ', '.join('%s %d' % kv for kv in sorted(counts.items()))))
    covered = {}
    for va in h.m.seen:
        start = image.fde(va)[0]
        covered[start] = covered.get(start, 0) + 1
    print('steps %d; instructions executed per body: %s' % (
        h.m.steps, ', '.join('%#x:%d' % kv for kv in sorted(covered.items()))))
    for start in BODIES:
        if start not in covered:
            failures.append('body %#x never runs' % start)
    for start in covered:
        if start not in BODIES:
            failures.append('code outside the listed bodies ran: %#x' % start)
    for patches, what in CONTROLS:
        other, _ = derive(image, patches, safe=True)
        changed = [a[0] for a, b in zip(rows, other) if a != b]
        print('control %-20s %-52s %3d/%d records change%s' % (
            ' '.join('%#x:%02x->%02x' % (va, image.blob[image.offset(va)], byte) for va, byte in list(patches.items())[:1]),
            what, len(changed), len(rows), (' (' + ', '.join(changed[:3]) + ')') if changed else ''))
        if not changed:
            failures.append('control %s not detected' % what)
    if args.write:
        ORACLE.write_text(text)
    elif not ORACLE.exists() or ORACLE.read_text() != text:
        failures.append('oracle.tsv differs from the re-derived records')
    print('oracle.tsv sha256 %s' % hashlib.sha256(text.encode()).hexdigest())
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: oracle.tsv re-derived from #115 bytes')


if __name__ == '__main__':
    main()
