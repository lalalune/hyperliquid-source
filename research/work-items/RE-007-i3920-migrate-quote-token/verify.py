#!/usr/bin/env python3
"""RE-007 #3920: run node #115 raw 16 (migrateDexQuoteToken) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. The harness is that of RE-007-i3920-set-oracle:
the target's own constructor, asset step and commit make the DEX `xyz` with four
assets. Each vector starts from that image, sets a few words (SETUP below), then runs
the dispatcher 0x2c47660 once per action.

Action image: tag 16, +8 name of the DEX, +0x20 name of the new DEX, +0x38 full name,
+0x50 collateral token, +0x58 optional oracle updater, +0x6d Star flag.

SETUP, all else is the target's own state:
  off        the disabled byte +0x468 (1 = disabled by its deployer)
  quote      the map of quote tokens at exchange +0x378: token:disabled
  chain      exchange +0xb9a
  coll       collateral token of the DEX, row +0x58
  record     margin table ID and mode of one asset record
  last, lane, range, live, grant, star   as in RE-007-i3920-set-oracle
  table      raw 4 (insertMarginTable) through the same dispatcher
  funding    raw 8 (setFundingMultipliers) through the same dispatcher
  fee, updater   optional addresses of the schema, +0x98 and +0x84
  caps       open interest caps of the schema at +0x30
  used       number at row +0x448
  m          byte +0x469
  class      the byte +0x3c of the account record that 0x2a8a770 returns
  open-4, open   exchange +0x7b8 (class 4) and +0x7b9 (other classes)
The spot tokens of the exchange (+0x90) are those of the constructor's harness.
Modelled: as in that packet, the account record 0x2a8a770 (class 0 unless set) and
the stake check of the deployer 0x2c59480 (satisfied).

    python3 -B research/work-items/RE-007-i3920-migrate-quote-token/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import multiprocessing
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('set_oracle', HERE.parent / 'RE-007-i3920-set-oracle' / 'verify.py')
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
X, E, V, IMG, OWNER = base.X, base.E, base.V, base.IMG, base.OWNER
ORACLE, BODIES = HERE / 'oracle.tsv', HERE / 'bodies.tsv'
FEE, UPDATER, NEXT = b'\x0f' * 20, b'\x0a' * 20, b'\x0b' * 20
FUNDING_LEN = 0x90          # of the first map at +0x60 of the 0x200-byte state


class Harness(base.Exchange):
    def __init__(self, patches=None):
        super().__init__(patches)
        self.account = self.zero(0x100)
        for lookup in (0x2a8a770, 0x4ef4480):       # the second one in the dispatcher copies
            self.stub(lookup, lambda vm: self.pair(vm, self.account))
        for check in (0x55cfa30, 0x55cf5d0):        # their copies of 0x2c59480
            self.stub(check, lambda vm: vm.memory.write(vm.regs[X.RDI], 2, 0x1a2))
        inner = self.vm.step

        def step(row):      # raw 8 only: 0x63f0186 discards the result of bsr for a zero source
            vm = self.vm
            if row.op == 'bsr' and vm.get(row.b, row.width) == 0:
                vm.put(row.a, row.width, X.POISON)
                vm.zf = True
                vm.unsupported_flags.discard('zf')
                vm.unsupported_flags.update(('cf', 'of', 'sf', 'pf'))
                return row.next
            return inner(row)
        self.vm.step = step
        self.mem.put_bytes(self.ctx + 0x90, self.mem.bytes_at(V.EXCH, 0x308))
        self.base = bytes(self.mem.heap), self.cursor, dict(self.live)
        self.vm.seen.clear()

    def migrate(self, caller, dex, new, full, coll, updater, star):
        action = self.zero(0xa0)
        self.mem.write(action, 1, 16)
        for at, text in ((8, dex), (0x20, new), (0x38, full)):
            self.string(action + at, base.expand(text).encode())
        self.q(action + 0x50, coll)
        if updater:
            self.mem.write(action + 0x58, 1, 1), self.mem.put_bytes(action + 0x59, updater)
        self.mem.write(action + 0x6d, 1, star)
        result = self.call(action, caller)
        if self.gap:            # the shifted exchange of a dispatcher copy
            end = base.SPLIT + self.gap
            self.mem.put_bytes(self.ctx, self.mem.bytes_at(self.shifted, base.SPLIT))
            self.mem.put_bytes(self.ctx + base.SPLIT, self.mem.bytes_at(self.shifted + end, 0x4400 - base.SPLIT))
        return result

    def zero(self, n):
        at = super().zero(n)
        if n > 0x4400:
            self.shifted = at
        return at

    def setup(self, item):
        what, _, rest = item.partition(' ')
        m, schema = self.mem, self.mem.read(self.row + 0x4a0, 8)
        if what == 'off':
            m.write(self.row + 0x468, 1, int(rest))
        elif what == 'quote':
            rows = [tuple(map(int, t.split(':'))) for t in rest.split()]
            ptr = self.zero(16 * len(rows) + 16)
            for i, (token, flag) in enumerate(rows):
                self.q(ptr + 16 * i, token), self.q(ptr + 16 * i + 8, flag)
            for j, value in enumerate((len(rows) + 1, ptr, 0, len(rows))):
                self.q(self.ctx + 0x378 + 8 * j, value)
        elif what == 'chain':
            m.write(self.ctx + 0xb9a, 1, int(rest))
        elif what == 'coll':
            self.q(self.row + 0x58, int(rest))
        elif what == 'record':
            index, ident, mode = map(int, rest.split())
            at = m.read(self.row + 8, 8) + 32 * index
            m.write(at + 0x18, 4, ident), m.write(at + 0x1c, 1, mode)
        elif what == 'table':
            action, tiers = self.zero(0xa0), [tuple(map(int, t.split(':'))) for t in rest.split()[1].split(',')]
            m.write(action, 1, 4)
            self.string(action + 8, b'xyz'), self.string(action + 0x20, rest.split()[0].encode())
            ptr = self.zero(16 * len(tiers))
            for k, (lower, leverage) in enumerate(tiers):
                self.q(ptr + 16 * k, lower), m.write(ptr + 16 * k + 8, 1, leverage)
            for j, value in enumerate((len(tiers), ptr, len(tiers))):
                self.q(action + 0x38 + 8 * j, value)
            if self.call(action, OWNER, setup=True) != ('ok', []):
                raise X.Halt('raw 4 refused')
        elif what == 'funding':
            action = self.zero(0xa0)
            m.write(action, 1, 8)
            self.ring(action + 8, base.pairs(rest))
            if self.call(action, OWNER, setup=True) != ('ok', []):
                raise X.Halt('raw 8 refused')
        elif what == 'fee':
            m.write(schema + 0x99, 1, 1), m.put_bytes(schema + 0x9a, FEE)
        elif what == 'updater':
            m.write(schema + 0x84, 1, 1), m.put_bytes(schema + 0x85, UPDATER)
        elif what == 'caps':
            ptr = self.zero(32)
            self.q(ptr, int(rest)), self.q(ptr + 8, 5_000_000)
            for j, value in enumerate((2, ptr, 0, 1)):
                self.q(schema + 0x30 + 8 * j, value)
        elif what == 'used':
            self.q(self.row + 0x448, int(rest))
        elif what == 'm':
            m.write(self.row + 0x469, 1, int(rest))
        elif what == 'class':
            m.write(self.account + 0x3c, 1, int(rest))
        elif what in ('open-4', 'open'):
            m.write(self.ctx + (0x7b8 if what == 'open-4' else 0x7b9), 1, 1)
        else:
            super().setup(item)

    # -- state ---------------------------------------------------------------
    def tables(self, row):
        cap, ptr, head, n = (self.mem.read(row + 0x30 + 8 * j, 8) for j in range(4))
        out, word = [], lambda at, size=8: self.mem.read(at, size)
        for i in range(n):
            e = ptr + 72 * ((head + i) % cap)
            name = self.mem.bytes_at(word(e + 0x10), word(e + 0x18)).decode() if word(e + 0x18) else ''
            cap2, ptr2, head2, n2 = (word(e + 0x20 + 8 * j) for j in range(4))
            tiers = []
            for k in range(n2):
                t = ptr2 + 40 * ((head2 + k) % cap2)
                tiers.append('%d:%d' % (word(t), word(t + 0x20, 1)))
            out.append('%d=%s=%s' % (word(e, 4), name, ','.join(tiers)))
        return ' '.join(out) or '-'

    def dump(self, k):
        vecs = [self.mem.read(self.ctx + at + 8, 8) for at in (0x7c0, 0x3ac0)]
        self.row, self.state = vecs[0] + 0x510 * k, vecs[1] + 0x200 * k
        m, row, word = self.mem, self.row, lambda at: self.mem.read(at, 8)
        meta = self.decode.hip3(row + 0x378, [])
        recs = word(row + 8)
        records = ' '.join('%s/%d/%d/%d' % (m.bytes_at(word(recs + 32 * i + 8), word(recs + 32 * i + 16)).decode(), m.read(recs + 32 * i + 24, 4),
                                            m.read(recs + 32 * i + 28, 1), m.read(recs + 32 * i + 29, 1)) for i in range(word(row + 0x10)))
        books = word(self.state + 8)
        entries = ' '.join('%d/%d/%d' % tuple(word(books + 0x120 * i + o) for o in (0x108, 0x110, 0x118)) for i in range(word(self.state + 0x10)))
        coll = m.bytes_at(word(row + 0x20), word(row + 0x28)).decode()
        funding = word(self.state + FUNDING_LEN)
        return ' | '.join(('%d %d %s' % (word(row + 0x50), word(row + 0x58), coll), meta, records, entries, self.text_state(), self.tables(row), str(funding)))

    def sequence(self, vector):
        _, setup, actions = vector
        self.mem.heap[:], self.cursor, self.live = self.base[0], self.base[1], dict(self.base[2])
        self.mem.put_bytes(self.ctx + 0x60, base.words(base.T0))
        k = self.k
        self.dump(k)
        for item in setup:
            self.setup(item)
        old, count, results = self.dump(k), self.mem.read(self.ctx + 0x7d0, 8), []
        shown = [old]
        for caller, *what in actions:
            who = {'owner': OWNER, 'A': base.INSERT.USERS['A'], 'other': base.OTHER}[caller]
            status, warnings = self.migrate(who, *what)
            now = [self.dump(i) for i in range(k, self.mem.read(self.ctx + 0x7d0, 8))]
            if warnings:
                raise X.Halt('warnings')
            if status != 'ok' and now != shown:
                raise X.Halt('a refusal changed a row')
            results.append('%s ~ %s' % (status, ' ~ '.join(now) if now != shown else '='))
            shown = now
        return old, ' ;; '.join(results)


def go(dex='xyz', new='new', full='Second', coll=1, updater=None, star=0, caller='owner'):
    return caller, dex, new, full, coll, updater, star


QUOTE = 'quote 0:1 1:0'
OFF = ('off 1', QUOTE)
TABLES = ('table one 0:10,1000:5', 'table two 0:3')


def vectors():
    def v(label, *actions, setup=OFF):
        return label, tuple(setup), actions or (go(),)
    yield v('plain')
    yield v('live', setup=('live TEST B C D',) + OFF)
    yield v('one-live', setup=('live B',) + OFF)
    yield v('settings', setup=TABLES + ('record 0 51 0', 'record 1 52 1', 'record 2 7 2', 'funding B=2', 'fee', 'updater', 'caps 20001', 'used 3',
                                        'grant 9 21', 'range 9') + OFF)
    yield v('updater', go(updater=NEXT))
    yield v('updater-both', go(updater=NEXT), setup=('updater',) + OFF)
    # Which price the new assets start with.
    yield v('prices', setup=('last 0 111', 'lane 0 0 1111 1112', 'lane 0 1 2221 2222', 'lane 0 2 3331 3332', 'last 1 5', 'lane 1 0 4441 4442') + OFF)
    for price in (1, 9, 10, 99999, 100000, 100001, 123456, 999999, 12345678, 123456789012, 9007199254740993, 1000000000000001,
                  0xccccccccccccccc, 0x7ffffffffffffffe):
        yield v('price', setup=tuple('lane %d 1 %d 5' % (i, price) for i in range(4)) + OFF)
    # Who may do it, and when.
    for state in (0, 2, 3):
        yield v('state-%d' % state, setup=('off %d' % state, QUOTE))
        yield v('state-%d-stranger' % state, go(caller='other'), setup=('off %d' % state, QUOTE))
    yield v('stranger', go(caller='other'))
    yield v('granted', go(caller='A'), setup=('grant 21',) + OFF)
    yield v('granted-others', go(caller='A'), setup=('grant ' + ' '.join(str(t) for t in range(23) if t != 21),) + OFF)
    yield v('migrated-before', setup=('m 1',) + OFF)
    yield v('star', setup=('star',) + OFF)
    yield v('new-star', go(star=1))
    for token in (0, 1):
        yield v('new-star', go(coll=token, star=1), setup=('coll 1', 'off 1', 'quote 0:0 1:%d' % (1 - token)))
    yield v('star-to-star', go(coll=0, star=1), setup=('star', 'coll 1', 'off 1', 'quote 0:0 1:1'))
    yield v('star-to-star', go(star=1), setup=('star',) + OFF)
    yield v('twice', go(), go(new='two'))
    yield v('to-itself', go(new='xyz'))
    # Names.
    yield v('no-dex', go(dex=''))
    yield v('unknown-dex', go(dex='abc'))
    yield v('dex-100', go(dex='x*100'))
    yield v('dex-101', go(dex='x*101'))
    yield v('dex-101-stranger', go(dex='x*101', caller='other'))
    for name in ('', 'a', 'ab', 'abcd', 'abcde', 'New', 'n-w', 'n1w', '123', 'n:w', 'spot', 'main'):
        yield v('new-name', go(new=name))
    yield v('new-name', go(new='n*100'))
    yield v('new-name', go(new='n*101'))
    yield v('new-101-stranger', go(new='n*101', caller='other'))
    yield v('new-101-quote', go(new='n*101'), setup=('off 1', 'quote 0:0 1:0'))
    yield v('new-name-taken', go(new='xyz', coll=2), setup=('off 1', 'quote 0:1 1:0 2:0'))
    yield v('new-name-stranger', go(new='a', caller='other'))
    for n in (0, 1, 49, 50, 51, 100, 101):
        yield v('full-%d' % n, go(full='n*%d' % n if n else ''))
    yield v('full-101-quote', go(full='n*101'), setup=('off 1', 'quote 0:0 1:0'))
    yield v('full-101-token', go(full='n*101', coll=3))
    yield v('full-101-stranger', go(full='n*101', caller='other'))
    yield v('full-101-unknown', go(full='n*101', dex='abc'))
    yield v('full-101-enabled', go(full='n*101'), setup=('off 0', QUOTE))
    # The two tokens.
    for quote in ('0:0 1:0', '1:0', '0:1', '0:1 1:1', '0:0 1:1', '0:1 2:0', ''):
        yield v('quote', setup=('off 1', 'quote ' + quote))
        yield v('quote-stranger', go(caller='other'), setup=('off 1', 'quote ' + quote))
    yield v('token-0', go(coll=0))
    yield v('token-0-enabled', go(coll=0), setup=('off 1', 'quote 0:0'))
    yield v('token-2', go(coll=2), setup=('off 1', 'quote 0:1 2:0'))
    yield v('token-9', go(coll=9), setup=('off 1', 'quote 0:1 9:0'))
    for chain in range(5):
        for coll in (0, 1, 4, 0x168):
            yield v('chain-%d' % chain, setup=('coll %d' % coll, 'chain %d' % chain, 'off 1', QUOTE))
    # The account class of the deployer of the old DEX.
    for kind in range(6):
        yield v('class-%d' % kind, setup=('class %d' % kind,) + OFF)
    for kind in (2, 4, 5):
        for what in ('open-4', 'open'):
            yield v('class-%d-%s' % (kind, what), setup=('class %d' % kind, what) + OFF)
    yield v('class-2-enabled', setup=('class 2', 'off 1', 'quote 0:0 1:0'))
    yield v('class-2-granted', go(caller='A'), setup=('grant 21', 'class 2') + OFF)
    yield v('class-2-new-name', go(new='a'), setup=('class 2',) + OFF)
    # What the parts of the new DEX check.
    yield v('table-missing', setup=('record 1 60 1',) + OFF)
    yield v('table-large', setup=('table big 0:20,1000000:10,2000000:5', 'record 3 51 2') + OFF)
    yield v('no-fraction', setup=('lane 3 1 123 5',) + OFF)
    yield v('bad-name-and-quote', go(new='a'), setup=('off 1', 'quote 0:0 1:0'))
    yield v('bad-token-and-table', go(coll=3), setup=('record 1 60 1',) + OFF)
    yield v('migrated-before-quote', setup=('m 1', 'off 1', 'quote 0:0 1:0'))


VECTORS = list(vectors())


def derive(patches=None, safe=False, entry=base.DISPATCH):
    h, out = Harness(patches), []
    h.entry, h.gap = entry, base.COPIES.get(entry, 0)
    for vector in VECTORS:
        try:
            old, result = h.sequence(vector)
        except (X.Halt, X.EvidenceError, X.Panicked, E.Panic, ValueError, IndexError, OverflowError) as err:
            if not safe:
                raise X.Halt('%s: %s %s' % (vector[0], type(err).__name__, err))
            old, result = 'halt', '%s: %s' % (type(err).__name__, str(err).replace('\t', ' ').replace('\n', ' '))
        actions = ' ;; '.join('%s %s > %s "%s" %d %s %d' % (who, dex or '""', new or '""', full, coll, updater.hex() if updater else '-', star)
                              for who, dex, new, full, coll, updater, star in vector[2])
        out.append((vector[0], ', '.join(vector[1]), actions, old, result))
    return out, h


TABLES = [(0x60a7a8, 'entry'), (0x60a848, 'payload stage'), (0x5fe5ac, 'admission selection 0x2947ff0')]
CONTROLS = [        # patches, what, the bytes there (all are checked)
    ({0x2c481b8: 0x16}, 'permission action 21 -> 22', 0x2c481b7, 'b115'),
    ({0x2c49bc7: 0x66}, 'new name of 101 bytes let through', 0x2c49bc4, '4883fb65'),
    ({0x2c44d0e: 0x02}, 'state of the old DEX 3 -> 2', 0x2c44d07, '41c6876804000003'),
    ({0x2c44dd2: 0x85}, 'byte +0x469 of the old DEX, je -> jne', 0x2c44dd1, '0f84'),
    ({0x2c45092: 0x03}, 'networks 1 and 2 without a fixed token -> 1 to 3', 0x2c45090, '83f802'),
    ({0x2c45096: 0x05}, 'token of network 0, 4 -> 5', 0x2c45095, 'b804000000'),
    ({0x2c4509f: 0x69}, 'token of the other networks 0x168 -> 0x169', 0x2c4509e, 'b868010000'),
    ({0x2c450fb: 0x05}, 'account class 4 -> 5', 0x2c450fa, '3c04'),
    ({0x2c45274: 0x85}, 'old token still enabled, je -> jne', 0x2c45273, '0f84'),
    ({0x2c44f04: 0x69}, 'state put back at +0x469, not +0x468', 0x2c44f01, '41888d68040000'),
    ({0x2c44f7c: 0x40}, 'count of reserve deployments from +0x440', 0x2c44f78, '498b842448040000'),
    ({0x234ebd3: 0x33, 0x234ec01: 0x33, 0x234ec33: 0x33}, 'custom tables from 51 -> 52', 0x234ebd1, '833832'),
    ({0x37c2218: 0x00}, 'start price from the oracle lane, not the mark', 0x37c2213, 'f20f10440a20'),
    ({0x38b4b0e: 0x00}, 'byte +0x469 of the new DEX 1 -> 0', 0x38b4b07, '41c6866904000001'),
]
JOBS = 4


def job(what):
    return derive(what[0], True, what[1])[0]


def render(rows):
    head = ['# vector\tsetup\tcaller DEX > new name "full name" token oracle updater Star flag, per action'
            '\tbefore: index token name of token | limits, schema, state (settlement, deploy, count, disabled, +0x469), Star | '
            'name/table/mode/decimals | price/asset/word of the books | px:daily@time per lane | halted | last oracle update | '
            'custom tables | funding values\tstatus ~ the old and the new DEX after it, per action ("=": no change)']
    return '\n'.join(head + ['\t'.join(r) for r in rows]) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--write', action='store_true', help='rewrite oracle.tsv and bodies.tsv')
    args = ap.parse_args()
    failures = []
    for table, what in TABLES:
        at = IMG.offset(table + 4 * 16)
        print('table %#x[16] = %#x (%s)' % (table, table + int.from_bytes(IMG.blob[at:at + 4], 'little', signed=True), what))
    for _, what, va, want in CONTROLS:
        if IMG.blob[IMG.offset(va):][:len(want) // 2].hex() != want:
            failures.append('bytes at %#x' % va)
    rows, h = derive(safe=args.write)
    text, counts, covered = render(rows), {}, {}
    for r in rows:
        for part in r[4].split(' ;; '):
            key = part.split(' ')[0]
            counts[key] = counts.get(key, 0) + 1
        if r[3] == 'halt':
            failures.append('%s halts: %s' % (r[0], r[4]))
    print('%d records: %s' % (len(rows), ', '.join('%s %d' % kv for kv in sorted(counts.items()))))
    for va in h.vm.seen:
        covered.setdefault(IMG.fde(va)[:2], set()).add(va)
    lines = ['# start\tend\tsha256\tinstructions executed']
    for (start, end), seen in sorted(covered.items()):
        body = bytes(IMG.blob[IMG.offset(start):IMG.offset(start) + end - start])
        lines.append('%#x\t%#x\t%s\t%d' % (start, end, hashlib.sha256(body).hexdigest(), len(seen)))
    bodies = '\n'.join(lines) + '\n'
    print('steps %d; %d bodies ran (bodies.tsv)' % (h.vm.steps, len(covered)))
    with multiprocessing.Pool(JOBS) as pool:
        others = pool.map(job, [(c[0], base.DISPATCH) for c in CONTROLS] + [(None, entry) for entry in base.COPIES], 1)
    for (patches, what, *_), other in zip(CONTROLS, others):
        changed = [a[0] for a, b in zip(rows, other) if a != b]
        print('control %s %s: %d/%d records change (%s)' % (
            ' '.join('%#x:%02x->%02x' % (va, IMG.blob[IMG.offset(va)], byte) for va, byte in patches.items()),
            what, len(changed), len(rows), ', '.join(sorted(set(changed))[:4])))
        if not changed:
            failures.append('control %s not detected' % what)
    for entry, other in zip(base.COPIES, others[len(CONTROLS):]):
        print('dispatcher copy %#x: %s' % (entry, 'the same %d records' % len(rows) if other == rows else 'DIFFERENT'))
        if other != rows:
            first = next((a, b) for a, b in zip(rows, other) if a != b)
            failures.append('copy %#x differs: %s' % (entry, first[1][0] + ' ' + first[1][4][:200]))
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
