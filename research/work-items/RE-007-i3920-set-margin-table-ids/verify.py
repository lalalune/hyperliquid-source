#!/usr/bin/env python3
"""RE-007 #3920: run node #115 raw 6 (setMarginTableIds) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector builds an exchange image, a
raw 6 action image (tag byte 6, coin -> u32 map at +8) and a caller, then runs
the dispatcher 0x2c47660 from its entry until it returns or panics.

The image is that of RE-007-i3920-set-margin-modes plus, per DEX row:
  +0x18 of each 32-byte asset record: margin table ID (u32)
  +0x30  custom tables: ring (cap, ptr, head, len) of 72-byte elements (ID u32,
         table at +8 with its tier ring at +0x18 of the table), or a one-leaf B-tree
  +0x60  users with state (cap, ptr, len), empty here
The built-in tables 0x64fb8f0 are made by the target's own initializer 0x38dfb50.

The coin map is a ring of 32-byte elements (coin String, ID +0x18) or a B-tree
with 12-slot leaves (IDs at +0x110). Modelled: the allocator, memcmp/bcmp,
memcpy, memmove, memset and the panic slots.

The record is the result (byte +0, status word +0x10, u32 +0x14 of a 0x16a, or
the panic slot) and the ID of every record of every row. All other bytes of the
image must be unchanged, and a rejection must change nothing.

    python3 research/work-items/RE-007-i3920-set-margin-table-ids/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MODES = ROOT / 'research' / 'work-items' / 'RE-007-i3920-set-margin-modes' / 'verify.py'
_spec = importlib.util.spec_from_file_location('set_margin_modes', MODES)
mm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mm)
act, ins, x = mm.act, mm.ins, mm.x

ORACLE = HERE / 'oracle.tsv'
NONE = 1 << 63
DISPATCH, INIT = 0x2c47660, 0x38dfb50
ONCE, BUILTIN = 0x64fd8f0, 0x64fb8f0
MEMSET = 0x64df750

BODIES = {
    0x234b920: (0x234bbd7, 'collect the map keys'),
    0x238c4b0: (0x238c6c7, 'collect the keys of a B-tree map'),
    0x2445350: (0x24456fa, 'B-tree map into_iter next'),
    0x24a47c0: (0x24a49cd, 'entry bound'),
    0x2c43ef0: (0x2c440b8, 'apply'),
    0x2c440c0: (0x2c448ff, 'IDs to pairs'),
    DISPATCH: (0x2c4d2e9, 'deploy dispatcher'),
    0x2c66560: (0x2c6672e, 'row of one coin'),
    0x2c66a20: (0x2c66cfd, 'coin keys to one row (u32 value)'),
    0x2c94f00: (0x2c9524a, 'status drop'),
    0x370dff0: (0x370e114, 'initializer: one tier table'),
    0x3711460: (0x3711559, 'map insert (old ID, comparison)'),
    0x37c0890: (0x37c0a71, 'any leverage lower'),
    0x37c0bf0: (0x37c0dd1, 'any leverage, second half'),
    0x37c0de0: (0x37c0fc1, 'any leverage, second half'),
    0x37c1b60: (0x37c1d41, 'any leverage higher'),
    0x38b5600: (0x38b5969, 'compare two tier tables'),
    INIT: (0x38e00fa, 'initializer of the built-in tables'),
    0x39077c0: (0x3907b6a, 'initializer: B-tree next'),
    0x39094e0: (0x390988a, 'B-tree set next'),
    0x390f050: (0x390f392, 'B-tree map next'),
    0x3bcb350: (0x3bcb547, '(old ID, comparison) map to ring'),
    0x3c43150: (0x3c432f4, 'table of an ID (GOT 0x64e6dc0)'),
    0x3cc5bd0: (0x3cc5cf6, 'initializer: collect'),
    0x3cd80d0: (0x3cd8292, 'tier range of a view'),
    0x3d9a120: (0x3d9a219, 'initializer: collect'),
    0x3dac4e0: (0x3dac761, 'collect the B-tree map'),
    0x3db1bd0: (0x3db1e81, 'initializer: collect'),
    0x3dcffa0: (0x3dd0179, 'collect the users'),
    0x421a8b0: (0x421a9cc, 'asset word by coin (GOT 0x64e69b8)'),
    0x43cd290: (0x43cd582, "':' char searcher next_match"),
    0x446af70: (0x446b06e, 'row by name (GOT 0x64e6a68)'),
    0x4477d00: (0x4478667, 'writer (GOT 0x64e7c20)'),
    0x44e0810: (0x44e0b5a, 'status drop'),
    0x451e030: (0x451e19f, 'users to a B-tree set'),
    0x4550ee0: (0x4550fc4, 'ring rank binary search (tiers)'),
    0x4552d70: (0x4553089, 'ring rank binary search'),
    0x4556c50: (0x4556d6b, 'ring rank binary search (tables)'),
    0x4565590: (0x45656fa, 'initializer: tier ring'),
    0x456a990: (0x456aac7, 'ring grow or shrink'),
    0x469e170: (0x469e2d2, 'sub-deployer membership'),
    0x5962620: (0x5962684, 'RawVec grow_one (GOT 0x64e6b90)'),
    0x5963650: (0x5963739, 'RawVec finish_grow'),
}
GOT_REAL = {0x64e69b8: 0x421a8b0, 0x64e6a68: 0x446af70, 0x64e6b90: 0x5962620, 0x64e6dc0: 0x3c43150,
            0x64e7c20: 0x4477d00}

TABLES = [(0x60a7a8, 0x2c47bd2, 'payload-stage'), (0x60a848, 0x2c4966e, 'body'),
          (0x5fe5ac, 0x29483e7, 'admission selection 0x2947ff0')]
ANCHORS = [
    (0x2c47c17, 'call', 0x2c66a20, 'payload arm: all coins to one row'),
    (0x29483f7, 'call', 0x2c66a20, 'admission arm: the same'),
    (0x2c496d0, 'call', 0x24a47c0, 'body: entry bound'),
    (0x2c4975e, 'call', 0x2c440c0, 'body: IDs, then apply'),
    (0x2c44843, 'call', 0x2c43ef0, 'after the last ID: apply'),
    (0x4477dae, 'call', 0x38b5600, 'writer: compare the new and the old table'),
]
PANICS = [(0x646e368, 145, 105)]    # Option::unwrap on an empty tier table
CONTROLS = [
    ({0x2c47c5a: 0x0c}, 'permission action 13 -> 12 (0x2c47c59)'),
    ({0x2c66b6e: 0x75}, 'one-row compare je -> jne (0x2c66b6e)'),
    ({0x2c44355: 0x33}, 'lookup from ID 51 on (0x2c44352)'),
    ({0x2c44355: 0x31}, 'lookup from ID 49 on (0x2c44352)'),
    ({0x2c443a8: 0x84}, 'custom table found jne -> je (0x2c443a7)'),
    ({0x2c44197: 0xed}, 'ID before a missing one not kept (0x2c44195)'),
    ({0x4477d74: 0x1c}, 'write +0x18 -> +0x1c (0x4477d71)'),
    ({0x4477d6b: 0x06}, 'record stride 32 -> 64 (0x4477d68)'),
    ({0x2c43f75: 0x00}, 'the writer gets the asset as ID (0x2c43f71)'),
    ({0x3c4315f: 0x31}, 'built-in tables below 49 only (0x3c4315d)'),
]

USERS = ins.USERS
MAIN = ('', 'main', 0, 'BTC:3 ETH:5', '', '')


def dex(name, assets, state=0, grants='', tables='50=0:10'):
    """name, kind, disabled byte, 'coin:ID' records, 'action:user' grants, 'ID=lower:leverage,...' custom tables"""
    return (name, 'hip3', state, assets, grants, tables)


ABC = 'abc:A:10 abc:B:50 abc:C:3 abc:D:10'
STD = [MAIN, dex('abc', ABC), dex('xyz', 'xyz:A:3 xyz:B:50')]


def case(label, ids, rows=None, caller='Z', tree=False):
    return (label, rows or STD, caller, ids, tree)


def many(n, ident):
    return ' '.join('abc:%04d=%d' % (i, ident) for i in range(n))


def wide(n, ident):
    return [MAIN, dex('abc', ' '.join('abc:%04d:%d' % (i, ident) for i in range(n)))]


def vectors():
    two = [MAIN, dex('abc', 'abc:A:10 abc:B:60 abc:Z:0', tables='50=0:10 60=0:20,1000:10 4294967295=0:3')]
    for old, coin in ((10, 'abc:A'), (60, 'abc:B'), (0, 'abc:Z')):
        for new in (0, 1, 9, 10, 11, 20, 49, 50, 51, 59, 60, 61, 4294967294, 4294967295):
            yield case('%d-to-%d' % (old, new), '%s=%d' % (coin, new), two)
    yield case('two', 'abc:A=50 abc:C=49')
    yield case('all', 'abc:A=1 abc:B=2 abc:C=3 abc:D=4')
    yield case('last-missing', 'abc:A=50 abc:B=7 abc:C=51')
    yield case('second-missing', 'abc:A=5 abc:B=51 abc:C=0')
    yield case('first-missing', 'abc:A=51 abc:B=7')
    yield case('missing-before-zero', 'abc:A=0 abc:B=51')
    yield case('zero-second', 'abc:A=5 abc:B=0')
    yield case('table-of-other-dex', 'abc:A=70', [MAIN, dex('abc', ABC), dex('xyz', 'xyz:A:3', tables='70=0:5')])
    yield case('no-custom-tables', 'abc:A=50', [MAIN, dex('abc', 'abc:A:10', tables='')])
    yield case('no-custom-tables-built-in', 'abc:A=49', [MAIN, dex('abc', 'abc:A:10', tables='')])
    yield case('no-entries', '')
    yield case('two-dexes', 'abc:A=2 xyz:A=2')
    yield case('main-then-dex', 'BTC=1 abc:A=2')
    yield case('second-dex', 'xyz:A=50 xyz:B=4')
    yield case('main', 'BTC=1')
    yield case('main-stranger', 'BTC=1', caller='B')
    yield case('unknown-dex', 'qqq:A=2')
    yield case('unknown-coin', 'abc:Q=2')
    yield case('unknown-coin-stranger', 'abc:Q=2', caller='B')
    yield case('unknown-second-coin-missing-id', 'abc:A=51 abc:Q=2')
    yield case('coin-100', 'abc:Y*96=2', [MAIN, dex('abc', 'abc:Y*96:1')])
    yield case('coin-101', 'abc:Y*97=2', [MAIN, dex('abc', 'abc:Y*97:1')])
    yield case('stranger', 'abc:A=2', caller='B')
    yield case('stranger-missing-id', 'abc:A=51', caller='B')
    one = 'abc:A:10'
    yield case('granted-13', 'abc:A=2', [MAIN, dex('abc', one, grants='13:A')], caller='A')
    yield case('granted-others', 'abc:A=2', [MAIN, dex('abc', one, grants='6:A 12:A 14:A 16:A')], caller='A')
    yield case('granted-other-dex', 'abc:A=2', [MAIN, dex('abc', one), dex('xyz', 'xyz:A:3', grants='13:A')], caller='A')
    for state in (1, 2, 3):
        yield case('disabled-%d' % state, 'abc:A=2', [MAIN, dex('abc', one, state)])
    yield case('disabled-stranger', 'abc:A=2', [MAIN, dex('abc', one, 1)], caller='B')
    yield case('reverse-records', 'abc:A=4 abc:B=5 abc:C=6', [MAIN, dex('abc', 'abc:C:1 abc:B:2 abc:A:3')])
    yield case('tree-two', 'abc:A=50 abc:C=49', tree=True)
    yield case('tree-missing', 'abc:A=5 abc:B=51', tree=True)
    yield case('tree-group', 'abc:A=5 xyz:A=5', tree=True)
    yield case('tree-none', '', tree=True)
    yield case('entries-70', many(70, 50), wide(72, 3))


VECTORS = list(vectors())


class Harness(mm.Harness):
    def __init__(self, image, patches=None):
        self.image = image
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(BODIES)
        self.m.step_limit *= 8
        self.places = set()
        self.built = None
        relative = image.relative()
        for slot, target in GOT_REAL.items():
            if relative.get(slot) != target:
                raise x.EvidenceError('GOT %#x does not relocate to %#x' % (slot, target))
            self.m.memory.statics[slot] = target
        self.m.slots = {}
        for k, (slot, name) in enumerate(sorted({**ins.SLOTS, MEMSET: 'memset'}.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = getattr(self, name)
        self.events, self.sizes = [], {}
        self.m.memory.statics[ONCE] = 0

    def memset(self, m):
        at, value, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        m.memory.put_bytes(at, bytes([value & 255]) * count)
        m.regs[x.RAX] = at

    def coin_map(self, at, entries, tree):
        if tree:
            # Leaf (0x140 bytes): Strings at +8, IDs at +0x110, length u16 at +0x13e.
            leaf = self.zeroed(0x140, 8)
            for i, (coin, ident) in enumerate(entries):
                self.string(leaf + 8 + 24 * i, coin)
                self.put(leaf + 0x110 + 4 * i, ident, 4)
            self.put(leaf + 0x13e, len(entries), 2)
            values = (NONE, leaf if entries else 0, 0, len(entries))
        else:
            cap = len(entries) + 2 if entries else 0       # filled from the last slot, so it wraps
            head = cap - 1 if entries else 0
            ptr = self.zeroed(32 * cap, 8) if cap else 8
            for i, (coin, ident) in enumerate(entries):
                element = ptr + 32 * ((head + i) % cap)
                self.string(element, coin)
                self.put(element + 0x18, ident, 4)
            values = (cap, ptr, head, len(entries))
        for j, value in enumerate(values):
            self.put(at + 8 * j, value)

    def custom_tables(self, at, spec):
        tables = sorted((int(t.split('=')[0]), t.split('=')[1]) for t in spec.split())
        cap = len(tables) + 1 if tables else 0
        ptr = self.zeroed(72 * cap, 8) if cap else 8
        for i, (ident, tiers) in enumerate(tables):
            element = ptr + 72 * ((cap - 1 + i) % cap)
            self.put(element, ident, 4)
            tiers = [tuple(map(int, t.split(':'))) for t in tiers.split(',')]
            rows = self.zeroed(40 * len(tiers), 8)
            for k, (lower, leverage) in enumerate(tiers):
                self.put(rows + 40 * k, lower)
                self.put(rows + 40 * k + 0x20, leverage, 1)
            for j, value in enumerate((len(tiers), rows, 0, len(tiers))):
                self.put(element + 8 + 0x18 + 8 * j, value)
        for j, value in enumerate((cap, ptr, cap - 1 if cap else 0, len(tables))):
            self.put(at + 8 * j, value)

    @staticmethod
    def get_row(rows, ids):
        name = ids.split(':', 1)[0]
        return next(i for i, row in enumerate(rows) if row[0] == name)

    def run(self, vector):
        _, rows, caller, ids, tree = vector
        memory = self.m.memory
        memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        built = self.zeroed(0x2000, 8)
        if self.built is None:
            self.m.run(INIT, {x.RDI: built})
            self.built = self.top, bytes(memory.bytes_at(built, self.top - built))
        self.top = self.built[0]
        memory.put_bytes(built, self.built[1])
        for j in range(4 * 50):
            memory.statics[BUILTIN + 8 * j] = self.get(built + 8 * j)
        ctx = self.zeroed(0x4400)
        table = self.zeroed(0x510 * len(rows), 8)
        slots = []
        for i, (label, kind, state, assets, grants, tables) in enumerate(rows):
            row = table + 0x510 * i
            records = [a.rsplit(':', 1) for a in assets.split()]
            ptr = self.zeroed(32 * len(records), 8)
            for k, (coin, ident) in enumerate(records):
                self.string(ptr + 32 * k, mm.expand(coin))
                self.put(ptr + 32 * k + 0x18, int(ident), 4)
            slots.append([ptr + 32 * k + 0x18 for k in range(len(records))])
            for j, value in enumerate((len(records), ptr, len(records))):
                self.put(row + 8 * j, value)
            self.custom_tables(row + 0x30, tables)
            self.put(row + 0x50, i)
            self.put(row + 0x68, 8)
            self.put(row + 0x378, NONE if kind == 'main' else 0)
            self.put(row + 0x468, state, 1)
            schema = self.zeroed(0xb0, 8)
            self.put(row + 0x4a0, schema)
            self.string(schema, act.expand(label or '""'))
            pairs = sorted((int(g.split(':')[0]), [g.split(':')[1]]) for g in grants.split())
            self.ring(schema + 0x50, None, pairs)
            memory.put_bytes(schema + 0x70, USERS['Z'])
        for j, value in enumerate((len(rows), table, len(rows))):
            self.put(ctx + 0x7c0 + 8 * j, value)
        first, size = x.HEAP_BASE + 0x40, self.top - x.HEAP_BASE - 0x40
        entries = sorted((mm.expand(c), int(m)) for c, m in (e.rsplit('=', 1) for e in ids.split()))
        action = self.zeroed(0xa0, 8)
        self.put(action, 6, 1)
        self.coin_map(action + 8, entries, tree)
        who = self.zeroed(0x18)
        memory.put_bytes(who, USERS[caller])
        out = self.zeroed(0x100)
        before = bytes(memory.bytes_at(first, size))
        try:
            self.m.run(DISPATCH, {x.RDI: out, x.RSI: ctx, x.RDX: who, x.RCX: action})
            tag = self.get(out, 1)
        except x.Halt as err:
            if str(err) != 'panic slot panic_830' and '0x64df830' not in str(err):
                raise
            self.places.add(self.m.regs[x.RDI])
            tag, result = None, 'panic'
        after = bytes(memory.bytes_at(first, size))
        if tag == 0xe:
            result = '0xe'
        elif tag == 0xf:
            status = self.get(out + 0x10, 2)
            result = '0xf:%#x' % status
            if status == 0x16a:
                # For the first entry the register r13d is a leftover, not an ID.
                known = {int(t.split('=')[0]) for t in rows[self.get_row(rows, ids)][5].split()}
                first_missing = entries[0][1] >= 50 and entries[0][1] not in known
                result += ' -' if first_missing else ' %d' % self.get(out + 0x14, 4)
        elif tag is not None:
            raise x.Halt('result byte %#x' % tag)
        moved = {k for k in range(size) if before[k] != after[k]}
        if not moved <= {at - first + b for row in slots for at in row for b in range(4)} or (moved and tag == 0xf):
            raise x.Halt('bytes outside the IDs changed')
        return result, ' '.join(','.join(str(self.get(at, 4)) for at in row) or '-' for row in slots)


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
        at = image.offset(base + 4 * 6)
        got = base + int.from_bytes(blob[at:at + 4], 'little', signed=True)
        print('table %#x[6] = %#x (%s)' % (base, got, what))
        if got != want:
            failures.append('table %#x entry 6 is %#x' % (base, got))


def fmt_rows(rows):
    # A tier list keeps its commas as '/'.
    return '; '.join('%s,%s,%d,%s,%s,%s' % (n or '""', k, s, a.replace(' ', '+') or '-', g.replace(' ', '+') or '-',
                                            t.replace(',', '/').replace(' ', '+') or '-') for n, k, s, a, g, t in rows)


def derive(image, patches=None, safe=False):
    h = Harness(image, patches)
    out = []
    for vector in VECTORS:
        label, rows, caller, ids, tree = vector
        try:
            result, after = h.run(vector)
        except (x.Halt, x.EvidenceError, x.Panicked) as err:
            if not safe:
                raise type(err)('%s: %s' % (label, err))
            result, after = 'halt: %s' % err, '-'
        out.append((label, fmt_rows(rows), caller, ids or '-', 'tree' if tree else 'ring', result, after))
    return out, h


def render(rows):
    users = ['# user\t%s\t%s' % (name, USERS[name].hex()) for name in 'ABZ']
    head = ('# vector\trows (name,kind,disabled byte,coin:ID records,sub-deployers,custom tables)\tcaller'
            '\tcoin=ID entries\tmap\tresult (ID before a missing one)\tIDs after, per row')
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
        key = r[5].split(' ')[0]
        counts[key] = counts.get(key, 0) + 1
        if args.write:
            print(' | '.join((r[0], r[3][:50], r[5], r[6][:40])))
    print('%d records: %s' % (len(rows), ', '.join('%s %d' % kv for kv in sorted(counts.items()))))
    for place in sorted(h.places):
        at, size, line, column = (int.from_bytes(image.blob[image.offset(place) + a:image.offset(place) + b], 'little')
                                  for a, b in ((0, 8), (8, 16), (16, 20), (20, 24)))
        at = image.relative().get(place, at)
        name = bytes(image.blob[image.offset(at):image.offset(at) + size]).decode()
        print('panic location %#x %s:%d:%d' % (place, name, line, column))
        if (place, line, column) not in PANICS:
            failures.append('unlisted panic location %#x' % place)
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
        ORACLE.write_text(text, encoding="utf-8")
    elif not ORACLE.exists() or ORACLE.read_text(encoding="utf-8") != text:
        failures.append('oracle.tsv differs from the re-derived records')
    print('oracle.tsv sha256 %s' % hashlib.sha256(text.encode()).hexdigest())
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: oracle.tsv re-derived from #115 bytes')


if __name__ == '__main__':
    main()

