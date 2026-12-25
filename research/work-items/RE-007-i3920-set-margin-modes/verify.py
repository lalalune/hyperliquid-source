#!/usr/bin/env python3
"""RE-007 #3920: run node #115 raw 12 (setMarginModes) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector builds an exchange image, a
raw 12 action image (tag byte 12, coin -> mode map at +8) and a caller, then
runs the dispatcher 0x2c47660 from its entry until it returns.

Exchange fields the arm reads (offsets from the dispatcher's second argument):
  +0x7c0   DEX rows (cap, ptr, len), 0x510 bytes each: asset records at +0
           (32 bytes: name String, key u32 +0x18, mode byte +0x1c, decimals
           +0x1d), PDI word +0x50, Main tag +0x378, disabled byte +0x468,
           schema +0x4a0
  +0x42ae  hip3_no_cross

The coin map is a ring of 32-byte elements (coin String, mode byte +0x18) or a
B-tree with 12-slot leaves. Real code: every body in BODIES. Modelled: the
allocator, memcmp/bcmp, memcpy, memmove and the panic slots (packet
RE-010-node115-sub-deployer-table-insert).

The record is the result (byte +0, status word +0x10, text of a 0xf0) and the
mode byte of every record of every row. All other bytes of the exchange image,
rows, schemas and records must be unchanged, and a rejection must change nothing.

    python3 research/work-items/RE-007-i3920-set-margin-modes/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ACTION = ROOT / 'research' / 'work-items' / 'RE-010-node115-set-sub-deployers-action' / 'verify.py'
_spec = importlib.util.spec_from_file_location('set_sub_deployers_action', ACTION)
act = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(act)
ins, x = act.ins, act.x

ORACLE = HERE / 'oracle.tsv'
NONE = 1 << 63
DISPATCH = 0x2c47660

BODIES = {
    DISPATCH: (0x2c4d2e9, 'deploy dispatcher'),
    0x2c672c0: (0x2c6759d, 'coin keys to one row (u8 value)'),
    0x2365db0: (0x2366067, 'collect the map keys'),
    0x23865f0: (0x2386807, 'collect the keys of a B-tree map'),
    0x2441910: (0x2441cba, 'B-tree map into_iter next'),
    0x2c66560: (0x2c6672e, 'row of one coin'),
    0x43cd290: (0x43cd582, "':' char searcher next_match"),
    0x446af70: (0x446b06e, 'row by name (GOT 0x64e6a68)'),
    0x421a8b0: (0x421a9cc, 'asset word by coin (GOT 0x64e69b8)'),
    0x44e0810: (0x44e0b5a, 'status drop'),
    0x469e170: (0x469e2d2, 'sub-deployer membership'),
    0x4552d70: (0x4553089, 'ring rank binary search'),
    0x24a4c50: (0x24a4e5d, 'entry bound'),
    0x2c4e550: (0x2c4eec4, 'mode rules, coins to asset words'),
    0x2dc5cd0: (0x2dc60f8, 'asset -> mode map insert'),
    0x24c9340: (0x24c9461, 'asset ring key search'),
    0x24bd600: (0x24bd70d, 'VecDeque insert at index'),
    0x24dba70: (0x24dbce3, 'VecDeque wrap copy'),
    0x57febf0: (0x57fec88, 'VecDeque grow (GOT 0x64e5de0)'),
    0x5962620: (0x5962684, 'RawVec grow_one (GOT 0x64ebe70)'),
    0x5963650: (0x5963739, 'RawVec finish_grow'),
    0x2c42360: (0x2c425c3, 'apply'),
    0x2c94f00: (0x2c9524a, 'status drop (from 0x2c42360)'),
}
GOT_REAL = {0x64e6a68: 0x446af70, 0x64e69b8: 0x421a8b0, 0x64e5de0: 0x57febf0,
            0x64ebe70: 0x5962620}

TABLES = [(0x60a7a8, 0x2c47b3a, 'payload-stage'), (0x60a848, 0x2c48aac, 'body'), (0x5fe5ac, 0x294831a, 'admission selection 0x2947ff0')]
ANCHORS = [
    (0x2c47b7f, 'call', 0x2c672c0, 'payload arm: all coins to one row'),
    (0x294832a, 'call', 0x2c672c0, 'admission arm: the same'),
    (0x2c48b0c, 'call', 0x24a4c50, 'body: entry bound'),
    (0x2c48b98, 'call', 0x2c4e550, 'body: mode rules'),
    (0x2c48c1e, 'call', 0x2c42360, 'body: apply'),
]
TEXTS = [(0x60e345, b'cross margin not supported'),
         (0x60e35f, b'Cannot change normal margin mode to strict isolated or no cross margin mode')]

CONTROLS = [
    ({0x2c47bc2: 0x0d}, 'permission action 16 -> 13 (0x2c47bc1)'),
    ({0x2c66578: 0x65}, 'coin bound 100 -> 101, group step (0x2c66575)'),
    ({0x2c6740e: 0x75}, 'one-row compare je -> jne (0x2c6740e)'),
    ({0x2c4e804: 0xaf}, 'hip3_no_cross +0x42ae -> +0x42af (0x2c4e801)'),
    ({0x2c4e7fa: 0x74}, 'mode 0 test jne -> je (0x2c4e7fa)'),
    ({0x2c4e846: 0x75}, 'mode nonzero test je -> jne (0x2c4e846)'),
    ({0x2c4e856: 0x85}, 'stored mode zero je -> jne (0x2c4e855)'),
    ({0x2c4e854: 0x01}, 'stored mode compared with 1 (0x2c4e850)'),
    ({0x2c423fc: 0x1d}, 'write +0x1c -> +0x1d (0x2c423f8)'),
]

USERS = ins.USERS
MAIN = ('', 'main', 0, 'BTC:0 ETH:0', '')


def dex(name, assets, state=0, grants=''):
    """name spec, kind, disabled byte, 'coin:mode' records, 'action:user' grants"""
    return (name, 'hip3', state, assets, grants)


STD = [MAIN, dex('abc', 'abc:N:0 abc:C:1 abc:S:2 abc:M:0'), dex('xyz', 'xyz:C:1 xyz:N:0')]


def case(label, modes, rows=None, caller='Z', no_cross=0, tree=False):
    return (label, rows or STD, caller, modes, no_cross, tree)


def many(n, mode, first=0):
    return ' '.join('abc:%04d=%d' % (i, mode) for i in range(first, first + n))


def wide(n, mode):
    return [MAIN, dex('abc', ' '.join('abc:%04d:%d' % (i, mode) for i in range(n)))]


def vectors():
    for tag, coin in (('n', 'abc:N'), ('c', 'abc:C'), ('s', 'abc:S')):
        for mode in range(3):
            for flag in (0, 1):
                yield case('%s-to-%d-flag-%d' % (tag, mode, flag), '%s=%d' % (coin, mode), no_cross=flag)
    yield case('two', 'abc:C=2 abc:S=1')
    yield case('all', 'abc:C=0 abc:M=0 abc:N=0 abc:S=0')
    yield case('first-refused', 'abc:C=2 abc:M=1 abc:S=1')
    yield case('last-refused', 'abc:C=2 abc:S=1 abc:N=1')
    yield case('cross-before-change', 'abc:C=0 abc:N=1', no_cross=1)
    yield case('change-before-cross', 'abc:N=1 abc:S=0', no_cross=1)
    yield case('no-entries', '')
    yield case('two-dexes', 'abc:C=2 xyz:C=2')
    yield case('main-then-dex', 'BTC=0 abc:C=2')
    yield case('second-dex', 'xyz:C=2')
    yield case('main', 'BTC=0')
    yield case('main-stranger', 'BTC=0', caller='B')
    yield case('unknown-dex', 'qqq:C=2')
    yield case('unknown-coin', 'abc:Q=2')
    yield case('unknown-coin-stranger', 'abc:Q=2', caller='B')
    yield case('unknown-second-coin', 'abc:C=2 abc:Q=2')
    yield case('other-dex-before-unknown', 'abc:C=2 xyz:C=1 xyz:Q=2')
    yield case('unknown-before-other-dex', 'abc:C=2 abc:Q=2 xyz:C=1')
    yield case('coin-100', 'abc:Y*96=2')
    yield case('coin-101', 'abc:Y*97=2')
    yield case('coin-100-known', 'abc:Y*96=2', [MAIN, dex('abc', 'abc:Y*96:1')])
    yield case('coin-101-known', 'abc:Y*97=2', [MAIN, dex('abc', 'abc:Y*97:1')])
    yield case('stranger', 'abc:C=2', caller='B')
    yield case('stranger-refused-mode', 'abc:N=2', caller='B')
    yield case('granted-16', 'abc:C=2', [MAIN, dex('abc', 'abc:C:1', grants='16:A')], caller='A')
    yield case('granted-others', 'abc:C=2', [MAIN, dex('abc', 'abc:C:1', grants='13:A 14:A 15:A 17:A')], caller='A')
    yield case('granted-other-dex', 'abc:C=2', [MAIN, dex('abc', 'abc:C:1'), dex('xyz', 'xyz:C:1', grants='16:A')],
               caller='A')
    for state in (1, 2, 3):
        yield case('disabled-%d' % state, 'abc:C=2', [MAIN, dex('abc', 'abc:C:1', state)])
    yield case('disabled-stranger', 'abc:C=2', [MAIN, dex('abc', 'abc:C:1', 1)], caller='B')
    yield case('other-dex-disabled', 'abc:C=2', [MAIN, dex('abc', 'abc:C:1'), dex('xyz', 'xyz:C:1', 1)])
    yield case('reverse-records', 'abc:A=2 abc:B=2 abc:C=2', [MAIN, dex('abc', 'abc:C:1 abc:B:1 abc:A:1')])
    yield case('tree-two', 'abc:C=2 abc:S=1', tree=True)
    yield case('tree-refused', 'abc:C=2 abc:M=1', tree=True)
    yield case('tree-group', 'abc:C=2 xyz:C=1', tree=True)
    yield case('tree-none', '', tree=True)
    yield case('entries-64', many(64, 2), wide(66, 1))
    yield case('entries-64-last-refused', many(64, 2), [MAIN, dex('abc', wide(64, 1)[1][3][:-1] + '0')])


VECTORS = list(vectors())


class Harness(act.Harness):
    def __init__(self, image, patches=None):
        self.image = image
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(BODIES)
        relative = image.relative()
        for slot, target in GOT_REAL.items():
            if relative.get(slot) != target:
                raise x.EvidenceError('GOT %#x does not relocate to %#x' % (slot, target))
            self.m.memory.statics[slot] = target
        self.m.slots = {}
        for k, (slot, name) in enumerate(sorted(ins.SLOTS.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = getattr(self, name)
        self.events, self.sizes = [], {}

    def coin_map(self, at, entries, tree):
        if tree:
            if len(entries) > 11:
                raise x.Halt('one-leaf B-tree only')
            # Leaf (0x120 bytes): Strings at +8, length u16 at +0x112, mode bytes at +0x114.
            leaf = self.zeroed(0x120, 8)
            for i, (coin, mode) in enumerate(entries):
                self.string(leaf + 8 + 24 * i, coin)
                self.put(leaf + 0x114 + i, mode, 1)
            self.put(leaf + 0x112, len(entries), 2)
            values = (NONE, leaf if entries else 0, 0, len(entries))
        else:
            cap = len(entries) + 2 if entries else 0       # filled from the last slot, so it wraps
            head = cap - 1 if entries else 0
            ptr = self.zeroed(32 * cap, 8) if cap else 8
            for i, (coin, mode) in enumerate(entries):
                element = ptr + 32 * ((head + i) % cap)
                self.string(element, coin)
                self.put(element + 0x18, mode, 1)
            values = (cap, ptr, head, len(entries))
        for j, value in enumerate(values):
            self.put(at + 8 * j, value)

    def run(self, vector):
        _, rows, caller, modes, no_cross, tree = vector
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        ctx = self.zeroed(0x4400)
        table = self.zeroed(0x510 * len(rows), 8)
        flags = []
        for i, (label, kind, state, assets, grants) in enumerate(rows):
            row = table + 0x510 * i
            records = [a.rsplit(':', 1) for a in assets.split()]
            ptr = self.zeroed(32 * len(records), 8) if records else 8
            for k, (coin, mode) in enumerate(records):
                self.string(ptr + 32 * k, expand(coin))
                self.put(ptr + 32 * k + 0x1c, int(mode), 1)
            flags.append([ptr + 32 * k + 0x1c for k in range(len(records))])
            for j, value in enumerate((len(records), ptr, len(records))):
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
        self.put(ctx + 0x42ae, no_cross, 1)
        first, size = x.HEAP_BASE + 0x40, self.top - x.HEAP_BASE - 0x40
        entries = sorted((expand(c), int(m)) for c, m in (e.rsplit('=', 1) for e in modes.split()))
        action = self.zeroed(0xa0, 8)
        self.put(action, 12, 1)
        self.coin_map(action + 8, entries, tree)
        who = self.zeroed(0x18)
        self.m.memory.put_bytes(who, USERS[caller])
        out = self.zeroed(0x100)
        before = bytes(self.m.memory.bytes_at(first, size))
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
        moved = {k for k in range(size) if before[k] != after[k]}
        if not moved <= {at - first for row in flags for at in row} or (moved and tag != 0xe):
            raise x.Halt('bytes outside the mode bytes changed')
        return result, ' '.join(','.join(str(self.get(at, 1)) for at in row) or '-' for row in flags)


def expand(spec):
    """'abc:Y*96' is 'abc:' and 96 times Y"""
    if '*' in spec:
        head, count = spec.split('*')
        return (head[:-1] + head[-1] * int(count)).encode()
    return spec.encode()


def check_static(image, failures):
    blob = image.blob
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if e != end:
            failures.append('%s %#x FDE end %#x != %s' % (role, start, e, end))
        body = bytes(blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-44s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    for va, _, want, what in ANCHORS:
        raw = bytes(blob[image.offset(va):image.offset(va) + 5])
        got = va + 5 + int.from_bytes(raw[1:5], 'little', signed=True) if raw[0] == 0xe8 else 0
        print('anchor %#x call %#x %s' % (va, got, what))
        if got != want:
            failures.append('anchor %#x: %#x != %#x' % (va, got, want))
    for base, want, what in TABLES:
        at = image.offset(base + 4 * 12)
        got = base + int.from_bytes(blob[at:at + 4], 'little', signed=True)
        print('table %#x[12] = %#x (%s)' % (base, got, what))
        if got != want:
            failures.append('table %#x entry 12 is %#x' % (base, got))
    for at, text in TEXTS:
        got = bytes(blob[image.offset(at):image.offset(at) + len(text)])
        print('string %#x %r' % (at, got.decode('latin-1')))
        if got != text:
            failures.append('string at %#x differs' % at)


def fmt_rows(rows):
    return '; '.join('%s,%s,%d,%s,%s' % (n or '""', k, s, a.replace(' ', '+') or '-', g.replace(' ', '+') or '-')
                     for n, k, s, a, g in rows)


def derive(image, patches=None, safe=False):
    h = Harness(image, patches)
    out = []
    for vector in VECTORS:
        label, rows, caller, modes, no_cross, tree = vector
        try:
            result, flags = h.run(vector)
        except (x.Halt, x.EvidenceError, x.Panicked) as err:
            if not safe:
                raise type(err)('%s: %s' % (label, err))
            result, flags = 'halt: %s' % err, '-'
        out.append((label, fmt_rows(rows), caller, modes or '-', 'tree' if tree else 'ring', str(no_cross), result, flags))
    return out, h


def render(rows):
    users = ['# user\t%s\t%s' % (name, USERS[name].hex()) for name in 'ABZ']
    head = ('# vector\trows (name,kind,disabled byte,coin:mode records,sub-deployers)\tcaller\tcoin=mode entries\tmap'
            '\thip3_no_cross\tresult\tmodes after, per row')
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
        counts[r[6]] = counts.get(r[6], 0) + 1
        if args.write:
            print(' | '.join((r[0], r[3][:50], r[5], r[6][:40], r[7][:40])))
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
        print('control %-20s %-52s %2d/%d records change%s' % (
            ' '.join('%#x:%02x->%02x' % (va, image.blob[image.offset(va)], byte) for va, byte in patches.items()),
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
