#!/usr/bin/env python3
"""RE-007 #3920: run node #115 raw 4 (insertMarginTable) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector builds an exchange image, raw 4
action images (tag byte 4, DEX name +8, description +0x20, tiers Vec +0x38 with 16
bytes per tier: lower bound, leverage byte +8) and a caller, then runs the
dispatcher 0x2c47660 from its entry until it returns, once per action on the same
image.

The image is that of RE-007-i3920-set-margin-table-ids. The word +0x58 of a row,
which new tables take over, holds 700 plus the place of the row.

An insert ends with the test of a std Once at 0x64f01d8 (0x3c43033). It is taken as
done; its value is not used there. Every FDE start in .text counts as real code; bodies.tsv pins what ran. Modelled:
the allocator, memcmp/bcmp, memcpy, memmove, memset and the panic slots.

The record is the result (byte +0, status word +0x10, the reason of a 0x16b) and
the custom tables of every row as the target's own resolver 0x3c43150 returns
them: name, tiers (lower bound:leverage:deduction[:upper bound]) and word. All other
bytes of the image must be unchanged, and a rejection must change nothing.

    python3 research/work-items/RE-007-i3920-insert-margin-table/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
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
ids = load('RE-007-i3920-set-margin-table-ids')
act, x, expand = ids.act, ids.x, ids.mm.expand
ORACLE, BODIES = HERE / 'oracle.tsv', HERE / 'bodies.tsv'
NONE = 1 << 63
DISPATCH, RESOLVE = 0x2c47660, 0x3c43150
USERS = ids.USERS
WORD = 700
AFTER_ONCE = 0x64f01d8          # std Once state, forced after an insert (0x3c43033); 0 is done

TABLES = [(0x60a7a8, 0x2c47994, 'payload-stage'), (0x60a848, 0x2c48a42, 'body'),
          (0x5fe5ac, 0x294801b, 'admission selection 0x2947ff0')]
ANCHORS = [
    (0x2c47a0d, 0x446af70, 'payload arm: row by name'),
    (0x2c49d41, 0x446b070, 'body: row by name'),
    (0x2c49d8e, 0x469be20, 'body: checks, raw table to stored table'),
    (0x2c49e08, 0x3c42880, 'body: insert under the next ID'),
]
CONTROLS = [
    ({0x2c479a0: 0x63}, 'name bound of the arm 100 -> 99 (0x2c4799d)'),
    ({0x469be4a: 0xfa}, 'description bound 250 -> 249 (0x469be47)'),
    ({0x469bead: 0x05}, 'four tiers pass (0x469beaa)'),
    ({0x469bf53: 0x34}, 'first leverage 51 passes (0x469bf50)'),
    ({0x3c42a94: 0x33}, 'new ID 51 refused (0x3c42a91)'),
    ({0x2c49d7d: 0x50}, 'word +0x58 -> +0x50 (0x2c49d7a)'),
]

MAIN = ('', 'main', 0, 'BTC:3', '', '')
A = 'abc:A:10'


def dex(name, state=0, grants='', tables='50=0:50', star=False):
    return (name, 'star' if star else 'hip3', state, name + ':A:10', grants, tables)


STD = [MAIN, dex('abc'), dex('xyz')]


def case(label, tables, rows=None, caller='Z', name='abc'):
    """tables: list of (description spec, 'lower:leverage,...')"""
    if isinstance(tables, str):
        tables = [('t', tables)]
    return (label, rows or STD, caller, name, tables)


LIMIT, BIG = 0x0ccccccccccccccc, 10 ** 15
ODD = [2 * 50 * 49 * 48 + 7, 10 ** 9 + 7, 10 ** 12 + 1]


def custom(ids_):
    return ' '.join('%d=0:10' % i for i in ids_)


def vectors():
    for tiers in ('', '0:1', '0:50', '0:51', '0:255', '1:50', '1:51', '%d:50' % (LIMIT - 1), '%d:50' % LIMIT, '%d:50' % (2 ** 64 - 1)):
        yield case('one', tiers)
    for low in (0, 1, 2, 99, 100, 101, BIG, BIG + 1, LIMIT - 1, LIMIT, 2 ** 64 - 1):
        yield case('two', '0:50,%d:1' % low)
    for high, low in ((50, 50), (49, 50), (50, 49), (2, 1), (1, 1), (50, 51), (50, 255), (51, 1)):
        yield case('two-leverage', '0:%d,1000000:%d' % (high, low))
    yield case('two-both-wrong', '0:50,0:50')
    yield case('two-lower-and-leverage', '0:50,%d:51' % (BIG + 1))
    yield case('two-first-wrong', '5:50,0:255')
    for second, third in ((1000, 1001), (1000, 1000), (1000, 999), (1000, 0), (0, 1000), (1000, BIG), (1000, BIG + 1), (1000, LIMIT)):
        yield case('three', '0:50,%d:20,%d:3' % (second, third))
    yield case('three-leverage', '0:50,1000:20,2000:20')
    yield case('three-leverage', '0:50,1000:20,2000:51')
    yield case('three-second-wrong', '0:50,1000:50,1000:3')
    yield case('three-bound-before-order', '0:50,0:20,%d:3' % (BIG + 1))
    for n in ODD:
        yield case('three-deduction', '0:50,%d:49,%d:7' % (n, n + 12345))
        yield case('three-deduction', '0:3,%d:2,%d:1' % (n, n * 3 // 2))
    yield case('four', '0:50,1000:20,2000:10,3000:5')
    yield case('four-first-wrong', '1:50,1000:20,2000:10,3000:5')
    for n in (0, 1, 249, 250, 251, 300):
        yield case('description', [('d*%d' % n if n else '""', '0:7')])
    yield case('description-before-tiers', [('d*251', '')])
    yield case('two-tables', [('one', '0:10'), ('two', '0:20,500:10')])
    yield case('refused-between', [('one', '0:10'), ('two', '0:60'), ('three', '0:20')])
    yield case('same-twice', [('one', '0:10'), ('one', '0:10')])
    yield case('second-dex', '0:7', name='xyz')
    # The next ID and the size of the store.
    for tables in ('', custom([49]), custom([48, 49]), custom([50, 60]), custom([50, 4294967294]), custom([50, 4294967295])):
        yield case('ids', [('t', '0:7'), ('u', '0:8')], [MAIN, dex('abc', tables=tables)])
    for n in (31, 32, 62, 63, 64, 97, 98, 99, 100):
        yield case('store-%d' % n, [('t', '0:7'), ('u', '0:8,100:4')], [MAIN, dex('abc', tables=custom(range(50, 50 + n)))])
    yield case('store-100-wrong-table', '0:51', [MAIN, dex('abc', tables=custom(range(50, 150)))])
    yield case('main', '0:7', name='""')
    yield case('unknown-dex', '0:7', name='qqq')
    yield case('unknown-dex-wrong-table', '0:51', name='qqq')
    yield case('name-100', '0:7', [MAIN, dex('N*100')], name='N*100')
    yield case('name-101', '0:7', [MAIN, dex('N*101')], name='N*101')
    yield case('name-101-unknown', '0:7', name='N*101')
    yield case('star', '0:7', [MAIN, dex('abc', star=True)])
    yield case('stranger', '0:7', caller='B')
    yield case('stranger-wrong-table', '0:51', caller='B')
    grants = ' '.join('%d:A' % t for t in range(23) if t != 10)
    yield case('granted', '0:7', [MAIN, dex('abc', grants='10:A')], caller='A')
    yield case('granted-others', '0:7', [MAIN, dex('abc', grants=grants)], caller='A')
    for state in (1, 2, 3):
        yield case('disabled-%d' % state, '0:7', [MAIN, dex('abc', state)])


VECTORS = list(vectors())


class Harness(ids.Harness):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.m.real = copies.Starts(image)
        statics = dict(image.relative())
        statics.update(self.m.memory.statics)
        statics[AFTER_ONCE] = 0
        self.m.memory.statics = statics

    def resolve(self, row, ident):
        out = self.zeroed(0x20)
        self.m.run(RESOLVE, {x.RDI: out, x.RSI: row, x.RDX: ident})
        ptr, size, ring, word = (self.get(out + 8 * j) for j in range(4))
        name = bytes(self.m.memory.bytes_at(ptr, size)).decode() if size else ''
        cap, ptr, head, count = (self.get(ring + 8 * j) for j in range(4))
        tiers = []
        for i in range(count):
            e = ptr + 40 * ((head + i) % cap)
            tier = '%d:%d:%d' % (self.get(e), self.get(e + 0x20, 1), self.get(e + 0x18))
            tiers.append(tier + (':%d' % self.get(e + 0x10) if self.get(e + 8) else ''))
        if len(name) > 10:
            name = '%s*%d' % (name[0], len(name))
        return '%d=%s|%s|%d' % (ident, name or '""', ','.join(tiers), word)

    def tables(self, row, known):
        """Every table that was not there at the start, by the target's resolver."""
        at, count = row + 0x30, self.get(row + 0x48)
        if self.get(at) != NONE:
            cap, ptr, head = (self.get(at + 8 * j) for j in range(3))
            idents = [self.get(ptr + 72 * ((head + i) % cap), 4) for i in range(count)]
        else:       # a B-tree of unsigned IDs: keys at +0x2c8, count +0x2f6, children +0x2f8
            idents = []

            def walk(node, height):
                n = self.get(node + 0x2f6, 2)
                for i in range(n + 1):
                    if height:
                        walk(self.get(node + 0x2f8 + 8 * i), height - 1)
                    if i < n:
                        idents.append(self.get(node + 0x2c8 + 4 * i, 4))
            walk(self.get(at + 8), self.get(at + 0x10))
            if len(idents) != count:
                raise x.Halt('%d tree keys, count %d' % (len(idents), count))
        if idents != sorted(idents) or not known <= set(idents):
            raise x.Halt('custom table IDs')
        new = [self.resolve(row, i) for i in idents if i not in known]
        return '%s%d%s' % ('tree ' if self.get(at) == NONE else '', count, ''.join(' ' + t for t in new))

    def old_bytes(self, row):
        """The heap bytes of a custom table store that is a ring (moved or freed by an insert)."""
        cap, ptr = self.get(row + 0x30), self.get(row + 0x38)
        return set(range(ptr, ptr + 72 * cap)) if cap != NONE else set()

    def run(self, vector):
        _, rows, caller, target, tables = vector
        memory = self.m.memory
        memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        built = self.zeroed(0x2000, 8)
        if self.built is None:
            self.m.run(ids.INIT, {x.RDI: built})
            self.built = self.top, bytes(memory.bytes_at(built, self.top - built))
        self.top = self.built[0]
        memory.put_bytes(built, self.built[1])
        for j in range(4 * 50):
            memory.statics[ids.BUILTIN + 8 * j] = self.get(built + 8 * j)
        ctx = self.zeroed(0x4400)
        table = self.zeroed(0x510 * len(rows), 8)
        bases, known, owned = [], [], set()
        for i, (label, kind, state, assets, grants, spec) in enumerate(rows):
            row = table + 0x510 * i
            bases.append(row)
            known.append({int(t.split('=')[0]) for t in spec.split()})
            coin, ident = assets.rsplit(':', 1)
            ptr = self.zeroed(32, 8)
            self.string(ptr, act.expand(label or '""') + b':A' if kind != 'main' else coin.encode())
            self.put(ptr + 0x18, int(ident), 4)
            for j, value in enumerate((1, ptr, 1)):
                self.put(row + 8 * j, value)
            self.custom_tables(row + 0x30, spec)
            self.put(row + 0x50, i)
            self.put(row + 0x58, WORD + i)
            owned.update(range(row + 0x30, row + 0x50))
            self.put(row + 0x68, 8)
            self.put(row + 0x378, NONE if kind == 'main' else 0)
            self.put(row + 0x408, 0 if kind == 'star' else NONE | 1)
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
        listed = ' / '.join(self.tables(row, k) for row, k in zip(bases, known))
        results = []
        for description, tiers in tables:
            tiers = [tuple(map(int, t.split(':'))) for t in tiers.split(',') if t]
            action = self.zeroed(0xa0, 8)
            self.put(action, 4, 1)
            self.string(action + 8, act.expand(target))
            self.string(action + 0x20, act.expand(description))
            ptr = self.zeroed(16 * len(tiers), 8) if tiers else 8
            for k, (lower, leverage) in enumerate(tiers):
                self.put(ptr + 16 * k, lower)
                self.put(ptr + 16 * k + 8, leverage, 1)
            for j, value in enumerate((len(tiers), ptr, len(tiers))):
                self.put(action + 0x38 + 8 * j, value)
            who = self.zeroed(0x18)
            memory.put_bytes(who, USERS[caller])
            out = self.zeroed(0x100)
            allowed = owned.union(*(self.old_bytes(row) for row in bases))
            before = bytes(memory.bytes_at(first, size))
            self.m.run(DISPATCH, {x.RDI: out, x.RSI: ctx, x.RDX: who, x.RCX: action})
            after = bytes(memory.bytes_at(first, size))
            tag = self.get(out, 1)
            now = ' / '.join(self.tables(row, k) for row, k in zip(bases, known))
            if tag == 0xe:
                result = '0xe'
            elif tag == 0xf:
                status = self.get(out + 0x10, 2)
                result = '0xf:%#x' % status
                if status == 0x16b:
                    at = [self.get(out + 0x18 + 8 * j) for j in range(2)]
                    result += ' ' + bytes(self.image.blob[self.image.offset(at[0]):][:at[1]]).decode()
            else:
                raise x.Halt('result byte %#x' % tag)
            moved = {first + k for k in range(size) if before[k] != after[k]}
            if tag != 0xe and (moved or now != listed):
                raise x.Halt('a rejection changed bytes')
            if not moved <= allowed:
                raise x.Halt('bytes outside the custom tables changed')
            results.append('%s -> %s' % (result, now if now != listed else '='))
            listed = now
        return '; '.join(results)


def check_static(image, failures):
    blob, relative = image.blob, image.relative()
    for va, want, what in ANCHORS:
        raw = bytes(blob[image.offset(va):image.offset(va) + 6])
        got = relative.get(va + 6 + int.from_bytes(raw[2:6], 'little', signed=True)) if raw[:2] == b'\xff\x15' else 0
        print('anchor %#x call %#x %s' % (va, got, what))
        if got != want:
            failures.append('anchor %#x: %#x != %#x' % (va, got, want))
    for base, want, what in TABLES:
        at = image.offset(base + 4 * 4)
        got = base + int.from_bytes(blob[at:at + 4], 'little', signed=True)
        print('table %#x[4] = %#x (%s)' % (base, got, what))
        if got != want:
            failures.append('table %#x entry 4 is %#x' % (base, got))


def fmt_tables(spec):
    # A run of ten or more IDs with one tier list is written first..last=tiers.
    parts = spec.split()
    if len(parts) < 10:
        return '+'.join(p.replace(',', '/') for p in parts) or '-'
    return '%s..%s' % (parts[0].split('=')[0], parts[-1])


def fmt_rows(rows):
    return '; '.join('%s,%s,%d,%s,%s' % (n or '""', k, s, g.replace(' ', '+') or '-', fmt_tables(t))
                     for n, k, s, _, g, t in rows)


def derive(image, patches=None, safe=False):
    h = Harness(image, patches)
    out = []
    for vector in VECTORS:
        label, rows, caller, target, tables = vector
        try:
            result = h.run(vector)
        except (x.Halt, x.EvidenceError, x.Panicked) as err:
            if not safe:
                raise type(err)('%s: %s' % (label, err))
            result = 'halt: %s' % err
        out.append((label, fmt_rows(rows), caller, target, '; '.join('%s %s' % t for t in tables), result))
    return out, h


def render(rows):
    users = ['# user\t%s\t%s' % (name, USERS[name].hex()) for name in 'ABZ']
    head = ('# vector\trows (name,kind,disabled byte,sub-deployers,custom tables)\tcaller\tDEX name'
            '\tdescription lower:leverage tiers, per action'
            '\tresult -> per row: count and new tables ID=name|lower:leverage:deduction[:upper] tiers|word, per action')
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
        for part in r[5].split('; '):
            key = part.split(' ')[0]
            counts[key] = counts.get(key, 0) + 1
        if args.write:
            print(' | '.join((r[0], r[3][:20], r[4][:90], r[5][:230])))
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
        other, _ = copies.derive(sys.modules[__name__], image, entry, gap)
        same = other == rows
        print('dispatcher copy %#x: %s' % (entry, 'the same %d records' % len(rows) if same else 'DIFFERENT'))
        if not same:
            failures.append('copy %#x differs' % entry)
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
