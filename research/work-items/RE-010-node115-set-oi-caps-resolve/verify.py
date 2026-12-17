#!/usr/bin/env python3
"""RE-010 #3920: run the node #115 setOpenInterestCaps coin conversion 0x2c4efa0.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. The deploy dispatcher's raw 7 body calls
0x2c4efa0(out, ctx, caps) at 0x2c490a3 and hands the converted container to
0x2c44900 at 0x2c4912b (RE-010-node115-set-oi-caps-apply). Each vector builds
the context's clearinghouse rows (vector at ctx+0x7c0, stride 0x510) and an
action map of 40-byte (coin String, Option<u64> cap) ring entries, runs
0x2c4efa0 with its callees from their own bytes, and records the status, the
converted (asset, Option<cap>) entries and every current-OI value the
conversion asked for. A successful container is then passed to 0x2c44900, also
from its own bytes, and every HIP-3 row's asset_to_oi_cap is recorded.

Real code: 0x2c4efa0; the row lookup by name 0x446af70 (GOT 0x64e6a68); the
asset lookup 0x421a8b0 (GOT 0x64e69b8); the current-OI value 0x4485840
(GOT 0x64e7ca0) and its ring search 0x45547e0; the ':' searcher 0x43cd290 and
memchr 0x16818b0 (GOT 0x64dfcb0); the result-map insert 0x2dbefa0 and the
container code it reaches; 0x2c44900 with the bodies of the apply packet.
Modelled: malloc, free, realloc, memcpy, memmove, bcmp and the panic slots.

The records must equal oracle.tsv, which
src/dex-registry/tests/oi_caps_resolve_emulated.rs replays against
DexRegistry::resolve_open_interest_caps and apply_open_interest_caps.

    python3 research/work-items/RE-010-node115-set-oi-caps-resolve/verify.py [--write]
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402

ORACLE = HERE / 'oracle.tsv'
NONE = 1 << 63
RESOLVE, APPLY = 0x2c4efa0, 0x2c44900
OI_RETURN = 0x2c4f293              # after the call through GOT 0x64e7ca0: RAX = Some flag, RDX = value
BODIES = {
    0x2c4efa0: (0x2c4fa23, 'setOpenInterestCaps coin conversion'),
    0x446af70: (0x446b06e, 'row by DEX name (GOT 0x64e6a68)'),
    0x421a8b0: (0x421a9cc, 'asset word by coin (GOT 0x64e69b8)'),
    0x4485840: (0x448599f, 'current OI value (GOT 0x64e7ca0)'),
    0x45547e0: (0x4554901, 'OI map ring key search'),
    0x43cd290: (0x43cd582, "':' char searcher next_match"),
    0x16818b0: (0x1681987, 'memchr (GOT 0x64dfcb0)'),
    0x2dbefa0: (0x2dbf409, 'result map insert'),
    0x24c5160: (0x24c527c, 'result ring key search'),
    0x24b9d30: (0x24b9e2d, 'result VecDeque insert at index'),
    0x24dd3f0: (0x24dd6c5, 'result VecDeque wrap copy'),
    0x44e0810: (0x44e0b5a, 'status drop'),
    # 0x2c44900 and the code it reaches (RE-010-node115-set-oi-caps-apply).
    0x2c44900: (0x2c44c42, 'setOpenInterestCaps apply'),
    0x2dc3ef0: (0x2dc432d, 'asset_to_oi_cap insert'),
    0x2dcd2b0: (0x2dcd59e, 'asset_to_oi_cap remove'),
    0x24c5280: (0x24c53a1, 'ring key search'),
    0x24b9e30: (0x24b9f3f, 'VecDeque insert at index'),
    0x24d9b90: (0x24d9e03, 'VecDeque remove'),
    0x57fca80: (0x57fcb18, 'VecDeque grow (GOT 0x64e5c48)'),
    0x57fe530: (0x57fe5cb, 'result VecDeque grow (GOT 0x64e5c40)'),
    0x59621c0: (0x5962224, 'result RawVec grow_one (GOT 0x64ebe40)'),
    0x5963650: (0x5963739, 'result RawVec finish_grow'),
    0x43bbbf0: (0x43bbc54, 'RawVec grow_one (GOT 0x64e66d8)'),
    0x43bd550: (0x43bd639, 'RawVec finish_grow'),
}
GOT_REAL = {0x64e6a68: 0x446af70, 0x64e69b8: 0x421a8b0, 0x64e7ca0: 0x4485840, 0x64dfcb0: 0x16818b0,
            0x64e5c48: 0x57fca80, 0x64e66d8: 0x43bbbf0, 0x64e5c40: 0x57fe530,
            0x64ebe40: 0x59621c0}
SLOTS = {0x64df480: 'malloc', 0x64df4a0: 'free', 0x64df508: 'memcpy', 0x64df568: 'memmove',
         0x64df588: 'realloc', 0x64df9f8: 'bcmp', 0x64df498: 'alloc_error', 0x64df6a0: 'unwrap_failed',
         0x64df620: 'bounds_panic', 0x64df520: 'add_overflow', 0x64df870: 'mul_overflow',
         0x64df570: 'slice_panic', 0x64df4c0: 'abort', 0x64df770: 'panic_770',
         0x64df580: 'alloc_580', 0x64df590: 'alloc_590'}
ROW = 0x510

# Rows: (DEX name, word +0x50, asset names, {asset: OI size}, per-index multipliers at entry +0x20).
STD = [
    ('', 0, ['BTC', 'ETH'], {}, [1, 1]),
    ('abc', 1, ['abc:X', 'abc:Y', 'abc:Z'], {10001: 4000000}, [1, 1, 1]),
    ('xyz', 2, ['xyz:A'], {20000: 3}, [700001]),
    ('neg', 3, ['neg:Q', 'neg:R', 'neg:S'], {30001: 1 << 62, 30002: -4000000}, [-1, 4, 1]),
    ('big', 4, ['big:B'], {40000: (1 << 53) + 3}, [1]),
]
DECOY = [STD[0], ('abc', 7, ['abc:X', 'abc:Y', 'abc:Z'], {}, [1, 1, 1])]
TWIN = [STD[0], ('dup', 1, ['dup:B', 'dup:A', 'dup:A'], {}, [1, 1, 1])]
LONG = 'abc:' + 'X' * 97           # 101 bytes
EDGE = 'abc:' + 'X' * 96           # 100 bytes
LONG_UNKNOWN = 'qqq:' + 'X' * 97   # 101 bytes, no row named qqq
LONG_MAIN = 'Z' * 101              # 101 bytes, no ':' (Main), no asset of that name
TOP = 0x0ccccccccccccccc           # first rejected cap

# name: (rows, [(coin, cap or None)]). Coins are listed in byte order, as the action map holds them.
VECTORS = [
    ('resolve', STD, [('abc:X', 5000000), ('abc:Y', None), ('abc:Z', 1000000)]),
    ('two-dexes', STD, [('abc:Z', 2000000), ('xyz:A', 1050001)]),
    ('main-coin', STD, [('BTC', 3000000), ('ETH', None)]),
    ('half-exact', STD, [('abc:Y', 2000000)]),
    ('half-below', STD, [('abc:Y', 1999999)]),
    ('half-rounded', STD, [('xyz:A', 1050001)]),
    ('half-rounded-below', STD, [('xyz:A', 1050000)]),
    ('min-cap', STD, [('abc:X', 1000000)]),
    ('too-low', STD, [('abc:X', 999999)]),
    ('cap-limit', STD, [('abc:X', 0x0ccccccccccccccb)]),
    ('cap-overflow', STD, [('abc:X', 0x0ccccccccccccccc)]),
    ('later-entry-fails', STD, [('abc:X', 1000000), ('abc:Y', 1)]),
    ('none-skips-checks', STD, [('neg:Q', None), ('neg:R', None)]),
    ('negative-multiplier', STD, [('neg:Q', 0x0ccccccccccccccb)]),
    ('oi-overflow', STD, [('neg:R', 0x0ccccccccccccccb)]),
    ('negative-oi', STD, [('neg:S', 1000000)]),
    ('f64-oi', STD, [('big:B', (1 << 52) + 2)]),
    ('f64-oi-below', STD, [('big:B', (1 << 52) + 1)]),
    ('unknown-dex', STD, [('qqq:X', None)]),
    ('unknown-coin', STD, [('abc:W', None)]),
    ('coin-100', STD, [(EDGE, None)]),
    ('coin-101', STD, [(LONG, None)]),
    ('empty-coin', STD, [('', None)]),
    ('empty-prefix', STD, [(':X', None)]),
    ('two-colons', STD, [('abc:X:Y', None)]),
    ('error-order', STD, [('abc:X', 1), ('qqq:Y', None)]),
    ('sorted-by-asset', STD, [('big:B', (1 << 52) + 2), ('neg:S', 1000000)]),
    ('index-word', DECOY, [('abc:Y', 1000000)]),
    ('first-equal-name', TWIN, [('dup:A', None)]),
    ('no-rows', [], [('BTC', None)]),
    # Review of 08278252b, finding 1: the length check comes before the DEX lookup, the asset
    # scan and the cap checks, and entries are checked one at a time.
    ('long-unknown-dex', STD, [(LONG_UNKNOWN, None)]),
    ('long-unknown-dex-low-cap', STD, [(LONG_UNKNOWN, 5)]),
    ('long-main', STD, [(LONG_MAIN, None)]),
    ('entry-before-length', STD, [('abc:X', 1), (LONG_UNKNOWN, None)]),
    # Finding 2: the DEX lookup and the asset scan come before the cap checks, and the cap bound
    # is an unsigned compare.
    ('unknown-dex-low-cap', STD, [('qqq:X', 1)]),
    ('unknown-dex-cap-overflow', STD, [('qqq:X', TOP)]),
    ('unknown-coin-low-cap', STD, [('abc:W', 1)]),
    ('unknown-coin-cap-overflow', STD, [('abc:W', TOP)]),
    ('cap-2^63', STD, [('abc:X', 1 << 63)]),
    ('cap-2^64-1', STD, [('abc:X', (1 << 64) - 1)]),
]

# Single-byte code patches: (VA, new byte, what changes).
CONTROLS = [
    (0x2c4f17f, 0x65, 'coin length bound 100 -> 101'),
    (0x2c4f1b9, 0x3b, "searched byte ':' -> ';'"),
    (0x2c4f260, 0x02, 'Some tag test 1 -> 2'),
    (0x2c4f269, 0xcb, 'cap bound 0x0ccc..cc -> 0x0ccc..cb'),
    (0x2c4f275, 0x8d, 'cap bound jae -> jge (signed)'),
    (0x2c4f27d, 0x41, 'minimum cap 1000000 -> 1000001'),
    (0x2c4f2a9, 0xe4, 'half factor at 0x459490 -> 0x459491'),
    (0x2c4f323, 0x7c, 'cap >= half: jge -> jl'),
    (0x421a8d5, 0x11, 'asset base 10000 -> 10001'),
    (0x446afd5, 0x18, 'row name length schema+0x10 -> +0x18'),
]


class Panic(Exception):
    pass


class Harness:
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
        for k, (slot, name) in enumerate(sorted(SLOTS.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = getattr(self, name)
        base_step = self.m.step

        def step(row):
            if row.va == OI_RETURN:
                regs = self.m.regs
                self.oi_calls.append((regs[x.R15], regs[x.RAX] & 0xff, regs[x.RDX]))
            return base_step(row)
        self.m.step = step
        self.oi_calls, self.events, self.sizes = [], [], {}

    # allocator and libc ------------------------------------------------
    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += max(size, 1)
        self.sizes[at] = size
        return at

    def put(self, at, value, size=8):
        self.m.memory.write(at, size, value & ((1 << (8 * size)) - 1))

    def get(self, at, size=8):
        return self.m.memory.read(at, size)

    def malloc(self, m):
        self.events.append('malloc:%d' % m.regs[x.RDI])
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI])

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        self.events.append('realloc:%d->%d' % (self.sizes[old], size))
        new = self.alloc(size)
        m.memory.put_bytes(new, m.memory.bytes_at(old, min(size, self.sizes[old])))
        m.regs[x.RAX] = new

    def free(self, m):
        self.events.append('free:%d' % m.regs[x.RSI])

    def memcpy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    memmove = memcpy

    def bcmp(self, m):
        a, b, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        m.regs[x.RAX] = int(m.memory.bytes_at(a, n) != m.memory.bytes_at(b, n)) if n else 0

    def _panic(name):
        def hook(self, m):
            raise Panic(name)
        return hook
    alloc_error = _panic('alloc_error')
    bounds_panic = _panic('bounds')
    add_overflow = _panic('add_overflow')
    mul_overflow = _panic('mul_overflow')
    slice_panic = _panic('slice')
    abort = _panic('abort')
    panic_770 = _panic('panic_770')
    alloc_580 = _panic('alloc_580')
    alloc_590 = _panic('alloc_590')

    def unwrap_failed(self, m):
        raise Panic('unwrap:%#x' % self.get(m.regs[x.RDX], 2))

    # images -----------------------------------------------------------
    def text(self, data):
        if not data:
            return 1
        at = self.alloc(len(data), 1)
        self.m.memory.put_bytes(at, data)
        return at

    def ring(self, at, cap, entries, width):
        ptr = self.alloc(8 * width * cap, 8) if cap else 8
        for i, entry in enumerate(entries):
            for j, word in enumerate(entry):
                self.put(ptr + 8 * width * i + 8 * j, word)
        for j, value in enumerate((cap, ptr, 0, len(entries))):
            self.put(at + 8 * j, value)

    def context(self, rows):
        ctx = self.alloc(0x7d8, 8)
        base = self.alloc(ROW * len(rows), 8)
        maps = []
        for i, (name, word, assets, oi, mults) in enumerate(rows):
            row = base + ROW * i
            names = self.alloc(32 * len(assets), 8) if assets else 8
            for k, asset in enumerate(assets):
                raw = asset.encode()
                for j, value in enumerate((len(raw), self.text(raw), len(raw), 0)):
                    self.put(names + 32 * k + 8 * j, value)
            for j, value in enumerate((len(assets), names, len(assets))):
                self.put(row + 8 * j, value)
            self.put(row + 0x50, word)
            self.ring(row + 0xf0, max(len(oi), 1), sorted(oi.items()), 2)
            table = self.alloc(96 * len(mults), 8)
            for k, mult in enumerate(mults):
                self.put(table + 96 * k + 0x20, mult)
            for j, value in enumerate((len(mults), table, len(mults))):
                self.put(row + 0x148 + 8 * j, value)
            self.put(row + 0x378, NONE if not name else 0)
            schema = self.alloc(0x90, 8)
            raw = name.encode()
            for j, value in enumerate((len(raw), self.text(raw), len(raw))):
                self.put(schema + 8 * j, value)
            self.ring(schema + 0x30, 0, [], 2)
            self.put(row + 0x4a0, schema)
            maps.append(None if not name else schema + 0x30)
        for j, value in enumerate((len(rows), base, len(rows))):
            self.put(ctx + 0x7c0 + 8 * j, value)
        return ctx, maps

    def read_ring(self, at, width):
        cap, ptr, head, n = (self.get(at + 8 * j) for j in range(4))
        if cap == NONE:
            raise x.Halt('B-tree form not decoded here')
        return [tuple(self.get(ptr + 8 * width * ((head + i) % cap) + 8 * j) for j in range(width))
                for i in range(n)]

    def run(self, rows, caps):
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events, self.oi_calls = [], []
        ctx, maps = self.context(rows)
        entries = []
        for coin, cap in caps:
            raw = coin.encode()
            entries.append((len(raw), self.text(raw), len(raw), 0 if cap is None else 1, cap or 0))
        action = self.alloc(0x20, 8)
        self.ring(action, max(len(entries), 1), entries, 5)
        out = self.alloc(0x70, 8)
        try:
            self.m.run(RESOLVE, {x.RDI: out, x.RSI: ctx, x.RDX: action})
        except Panic as err:
            return 'panic:%s' % err, None, list(self.oi_calls), None
        status = self.get(out, 2)
        if status == 0x1a2:
            result = [(a, None if t == 0 else c) for a, t, c in self.read_ring(out + 8, 3)]
            outcome = 'ok'
        else:
            result = None
            outcome = 'err:%#x' % status
            if status in (0xf0, 0x68):
                n = self.get(out + 0x18)
                outcome += ':' + self.m.memory.bytes_at(self.get(out + 0x10), n).decode() if n else ':'
        chain = None
        if result is not None:
            try:
                self.m.run(APPLY, {x.RDI: self.get(ctx + 0x7c8), x.RSI: self.get(ctx + 0x7d0), x.RDX: out + 8})
                chain = ' '.join('r%d={%s}' % (i, ','.join('%d:%d' % p for p in self.read_ring(at, 2)))
                                 for i, at in enumerate(maps) if at is not None)
            except Panic as err:
                chain = 'panic:%s' % err
        return outcome, result, list(self.oi_calls), chain


def fmt_rows(rows):
    return ';'.join('%s@%d=%s|%s|%s' % (name, word, ','.join(assets),
                                       ','.join('%d:%d' % kv for kv in sorted(oi.items())) or '-',
                                       ','.join(str(v) for v in mults))
                    for name, word, assets, oi, mults in rows)


def derive(h, safe=False):
    out = []
    for name, rows, caps in VECTORS:
        try:
            outcome, result, calls, chain = h.run(rows, caps)
        except (x.Halt, Panic) as err:
            if not safe:
                raise
            out.append((name, 'halt: %s' % err))
            continue
        out.append((
            name, fmt_rows(rows),
            ' '.join('%s/%s' % (coin, '-' if cap is None else cap) for coin, cap in caps),
            ' '.join('%d:%s' % (a, ('%d' % struct.unpack('<q', struct.pack('<Q', v))[0]) if some == 1 else 'none')
                     for a, some, v in calls) or '-',
            outcome,
            '-' if result is None else ' '.join('%d/%s' % (a, '-' if c is None else c) for a, c in result) or 'empty',
            chain or '-'))
    return out


def render(rows):
    head = ('# vector\trows (name@word=assets|oi|multipliers)\tcaps (coin/cap)\tcurrent OI asked (asset:value)'
            '\toutcome\tresolved (asset/cap)\tafter 0x2c44900')
    return '\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n'


def check_bodies(image, failures):
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if e != end:
            failures.append('%s %#x FDE end %#x != %#x' % (role, start, e, end))
        body = bytes(image.blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-40s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    # The raw 7 body passes the context and the 0x24a4e60 result to 0x2c4efa0, then its result to 0x2c44900.
    want = {0x2c490a3: RESOLVE, 0x2c4912b: APPLY}
    for site, target in want.items():
        raw = bytes(image.blob[image.offset(site):image.offset(site) + 5])
        got = site + 5 + int.from_bytes(raw[1:], 'little', signed=True)
        if raw[0] != 0xe8 or got != target:
            failures.append('raw 7 body call at %#x -> %#x' % (site, got))
    for va, text in ((0x60e435, b'Open interest cap too low'),
                     (0x60e3f1, b'Open interest cap must be at least half of the current open intere')):
        if bytes(image.blob[image.offset(va):image.offset(va) + len(text)]) != text:
            failures.append('message at %#x differs' % va)
    half = struct.unpack('<d', bytes(image.blob[image.offset(0x459490):image.offset(0x459490) + 8]))[0]
    print('half factor [0x459490] = %r' % half)
    if half != 0.5:
        failures.append('half factor is not 0.5')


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
    check_bodies(image, failures)
    h = Harness(image)
    rows = derive(h)
    text = render(rows)
    for r in rows:
        print('%-20s %-60s -> %s | %s | %s' % (r[0], r[2][:60], r[4][:48], r[5][:40], r[6][:60]))
    covered = {}
    for va in h.m.seen:
        covered[image.fde(va)[0]] = covered.get(image.fde(va)[0], 0) + 1
    print('steps %d; instructions executed per body: %s' % (
        h.m.steps, ', '.join('%#x:%d' % kv for kv in sorted(covered.items()))))
    for va, byte, what in CONTROLS:
        other = derive(Harness(image, {va: byte}), safe=True)
        changed = sum(a != b for a, b in zip(rows, other))
        print('control %#x %02x->%02x %-42s %2d/%d vectors change' % (
            va, image.blob[image.offset(va)], byte, what, changed, len(rows)))
        if not changed:
            failures.append('control %#x not detected' % va)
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
