#!/usr/bin/env python3
"""RE-012 #11361: where node #115 takes the values of the userFees reply.

Runs the reader 0x297b000 of request 20 whole with tools/x86_115.py (the ELF is read as data and
never executed) on exchange states built in memory, then the reply selector 0x2f00c30 on the
payload the reader returns, and records the reply bodies in states.tsv. Every function the two
reach runs from #115 bytes: the day collector 0x237c590 and its row closure 0x2c81080, chrono's
add-days 0x16290d0, the per-user lookups 0x4716880 / 0x4716cc0 / 0x4716f00 / 0x2b6e2b0, the
sorted-deque and B-tree searches, the rate call 0x3c18260, the schedule conversion 0x2ed6590 with
its collector 0x2ee5bc0, the referral call 0x3c17390, and the writers of RE-012-i11361-user-fees-reply.
Served: jemalloc malloc/realloc/sdallocx, memcpy/memmove/memset; the overflow report 0x4524e40 and
the panic slots stop a case. The two LazyLock defaults the closure falls back to (0x64fd958,
0x64fda80) hold what their init functions 0x3d25c00 and 0x44e9f40 return (interpreted here) and
their Once words the completed state 0.

Maps hold zero or one entry, so their lookups take the paths without hashing; day maps are the
sorted deque {cap, ptr, head, len} of 24-byte rows or the B-tree (niche word i64::MIN).

    python3 verify.py --write      # regenerate states.tsv
    python3 verify.py --check      # recompute, compare with states.tsv, run the mutation controls
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = _load('re015_reply_bytes', 'research/work-items/RE-015-i3921-info-reply-bytes-115/verify.py')
U = _load('re012_user_fees_reply', 'research/work-items/RE-012-i11361-user-fees-reply/verify.py')

OUT_TSV = HERE / 'states.tsv'
READER = 0x297B000
OVERFLOW = 0x4524E40                      # slot 0x64e4ea8
PANIC_SLOTS = (0x64DF770, 0x64DF830, 0x64DF620)
LAZY = ((0x64FD958, 0x50, 0x3D25C00), (0x64FDA80, 0x78, 0x44E9F40))  # data, size, init fn; Once after
LAZY_LOW, LAZY_HIGH = 0x64FD958, 0x64FDB00

# Exchange offsets read by the reader and its callees (all observed in the code listed in README).
EX_SIZE = 0x4D00
TODAY = 0x60                    # u32 chrono NaiveDate (0x297b028)
SPOT_USERS = 0x3F0              # map of 0x70-byte entries, key +0x58 (0x4716cc0); left empty
SPOT_TOTAL = 0x550              # hybrid day map of the exchange (0x2c8176a); left empty
DEXES, DEX_COUNT = 0x1338, 0x1340   # 0x510-byte DEX rows (0x2c813b6)
TRACKER = 0x1348                # fee tracker
VIP_PTR, VIP_LEN = TRACKER + 0x08, TRACKER + 0x10   # 0x30-byte rows (0x2ed65bb)
MM_PTR, MM_LEN = TRACKER + 0x20, TRACKER + 0x28     # 0x10-byte rows (0x2ed66fc)
STAKE_PTR, STAKE_LEN = TRACKER + 0x38, TRACKER + 0x40  # 0x10-byte rows (0x2ed6807, 0x297b540)
BASE = TRACKER + 0x68           # f64 cross, add, spotCross, spotAdd (0x2ed65a7, 0x3c18321)
REFERRAL = TRACKER + 0x88       # f64 (0x2ed67f8, 0x3c1756d)
SPOT_DOUBLE = TRACKER + 0xAC    # byte (0x2c812f1)
USERS = TRACKER + 0xB0          # map of 0x100-byte entries, key +0xe8 (0x4716f00, 0x2b6e2b0)
MODE = 0x170A                   # byte (0x2c813e0)
SUBS = 0x47C8                   # map of 0x38-byte entries, key +0x20 (0x4716880)
LINKS = 0x4C10                  # hybrid map (0x297b13f); left empty
# DEX row: +0x50 id, +0x68/+0x70 user entries (0x98 bytes, key +0x80, day map +0x28), +0x2f8 day map.
DEX_SIZE, DEX_ID, DEX_USERS, DEX_USER_COUNT, DEX_TOTAL = 0x510, 0x50, 0x68, 0x70, 0x2F8
DEX_ENTRY, DEX_ENTRY_KEY, DEX_ENTRY_DAYS = 0x98, 0x80, 0x28
# Fee user entry: +0 active byte, +0x08 rates, +0x28 level, +0x70 trial date, +0x78 factor,
# +0xa0 token ledger (hybrid), +0xc0 `l`, +0xc4 `r`.
FEE_ENTRY = 0x100
NICHE = 0x8000000000000000

A = R.A
B = R.B
SPECIAL, SPECIAL2 = 'ff' * 20, 'fe' * 20   # the two addresses 0x3c18260 answers with zeros
D = '0a' * 20
SUB1 = '1111111111111111111111111111111111111111'
SUB2 = '2222222222222222222222222222222222222222'


def f64(v):
    return struct.pack('<d', v)


class Exchange:
    """Lays out one exchange state in the interpreter heap."""

    def __init__(self, b, case):
        self.b, self.mem = b, b.m.memory
        self.base = b.heap.take(EX_SIZE)
        self.mem.put_bytes(self.base, b'\0' * EX_SIZE)
        self.case = case

    def put(self, off, data):
        self.mem.put_bytes(self.base + off, data)

    def block(self, data):
        at = self.b.heap.take(max(len(data), 1))
        self.mem.put_bytes(at, data)
        return at

    def vec(self, ptr_off, len_off, rows, align=8):
        """A Vec whose capacity word precedes the pointer."""
        ptr = self.block(b''.join(rows)) if rows else align
        self.mem.write(self.base + ptr_off - 8, 8, len(rows))
        self.mem.write(self.base + ptr_off, 8, ptr)
        self.mem.write(self.base + len_off, 8, len(rows))

    def day_map(self, at, rows, kind):
        """Hybrid day map at absolute address `at`: rows {day: (lane0, lane1)}, sorted by date."""
        keys = sorted(rows)
        if kind == 'tree':
            if not keys:
                self.mem.put_bytes(at, struct.pack('<3Q', NICHE, 0, 0))
                return
            R.need(len(keys) <= 11, 'one leaf')
            node = bytearray(b'\xa5' * 0xE8)
            node[0xB0:0xB8] = bytes(8)
            for i, k in enumerate(keys):
                node[16 * i:16 * i + 16] = struct.pack('<QQ', *rows[k])
                node[0xB8 + 4 * i:0xBC + 4 * i] = struct.pack('<I', U.naive_date(k))
            node[0xE6:0xE8] = struct.pack('<H', len(keys))
            self.mem.put_bytes(at, struct.pack('<3Q', NICHE, self.block(bytes(node)), 0))
            return
        cap, head = kind if isinstance(kind, tuple) else (len(keys), 0)
        cap = max(cap, len(keys))
        if not cap:
            self.mem.put_bytes(at, struct.pack('<4Q', 0, 8, 0, 0))
            return
        buf = bytearray(b'\xa5' * (24 * cap))
        for i, k in enumerate(keys):
            slot = (head + i) % cap
            buf[24 * slot:24 * slot + 24] = struct.pack('<I4xQQ', U.naive_date(k), *rows[k])
        self.mem.put_bytes(at, struct.pack('<4Q', cap, self.block(bytes(buf)), head, len(keys)))

    def build(self):
        c = self.case
        self.put(TODAY, struct.pack('<I', U.naive_date(c['today'])))
        self.put(BASE, struct.pack('<4d', *c['base']))
        self.put(REFERRAL, f64(c['referral']))
        self.put(MODE, bytes([c.get('mode', 0)]))
        self.vec(VIP_PTR, VIP_LEN, [struct.pack('<4dQd', *r[:4], r[4], r[5]) for r in c['vip']])
        self.vec(MM_PTR, MM_LEN, [struct.pack('<2d', *r) for r in c['mm']])
        self.vec(STAKE_PTR, STAKE_LEN, [struct.pack('<2d', *r) for r in c['stake']])
        # empty maps: spot users, spot total, links (deque form with no rows)
        for off in (SPOT_TOTAL, LINKS):
            self.day_map(self.base + off, {}, 'deque')
        self.mem.put_bytes(self.base + SPOT_USERS, struct.pack('<3Q', 0, 8, 0))
        # sub-accounts of the user: one map entry whose value is the list
        if c['subs']:
            rows = [b'\xa5' * 0x18 + R.addr(s) + b'\xa5' * 0x14 for s in c['subs']]
            entry = bytearray(b'\xa5' * 0x38)
            entry[0:0x18] = struct.pack('<3Q', len(rows), self.block(b''.join(rows)), len(rows))
            entry[0x20:0x34] = R.addr(c['user'])
            self.mem.put_bytes(self.base + SUBS, struct.pack('<3Q', 1, self.block(bytes(entry)), 1))
        else:
            self.mem.put_bytes(self.base + SUBS, struct.pack('<3Q', 0, 8, 0))
        # one DEX
        dex = self.block(b'\0' * DEX_SIZE)
        self.mem.write(dex + DEX_ID, 8, c.get('dex_id', 0))
        kind = c.get('kind', 'deque')
        if c['vlm'] is not None:
            who, rows = c['vlm']
            entry = self.block(b'\xa5' * DEX_ENTRY)
            self.mem.put_bytes(entry + DEX_ENTRY_KEY, R.addr(who))
            self.day_map(entry + DEX_ENTRY_DAYS, rows, kind)
            self.mem.put_bytes(dex + DEX_USERS - 8, struct.pack('<3Q', 1, entry, 1))
        else:
            self.mem.put_bytes(dex + DEX_USERS - 8, struct.pack('<3Q', 0, 8, 0))
        self.day_map(dex + DEX_TOTAL, {d: (n, 0) for d, n in c['total'].items()}, kind)
        self.mem.put_bytes(self.base + DEXES - 8, struct.pack('<3Q', 1, dex, 1))
        # fee user map: zero or one active entry
        if c['state'] is not None:
            who, rates, level, factor = c['state']
            e = bytearray(FEE_ENTRY)
            e[0] = 1
            e[0x08:0x30] = struct.pack('<5d', *rates, level)
            e[0x78:0x80] = f64(factor)
            e[0xA0:0xC0] = struct.pack('<4Q', 0, 8, 0, 0)     # empty token ledger `T`
            e[0xE8:0xFC] = R.addr(who)
            self.mem.put_bytes(self.base + USERS, struct.pack('<3Q', 1, self.block(bytes(e)), 1))
        else:
            self.mem.put_bytes(self.base + USERS, struct.pack('<3Q', 0, 8, 0))
        user = self.block(R.addr(c['user']) + b'\xa5' * 12)
        return self.base, user


def machine(img, patches=None):
    m, heap = R.machine(img, patches)
    reports = []

    def report(mm):
        reports.append(mm.regs[X.RSI])
        raise R.Fail('overflow report %#x' % mm.regs[X.RSI])

    def panic(mm):
        raise R.Fail('panic')

    rel = img.relative()
    m.slots[OVERFLOW] = report
    stop = {OVERFLOW}
    for slot in PANIC_SLOTS:
        m.slots[rel[slot]] = panic
        stop.add(rel[slot])
    m.real = m.real - stop
    # LazyLock defaults: the init functions' values, Once words complete (0).
    lazy = bytearray(LAZY_HIGH - LAZY_LOW)
    scratch = heap.take(0x100)
    for at, size, init in LAZY:
        m.memory.put_bytes(scratch, b'\xa5' * 0x100)
        R.need(m.run(init, {X.RDI: scratch}) == scratch, 'lazy init %#x' % init)
        lazy[at - LAZY_LOW:at - LAZY_LOW + size] = m.memory.bytes_at(scratch, size)
        lazy[at + size - LAZY_LOW:at + size - LAZY_LOW + 4] = bytes(4)
    heap.live.pop(scratch)
    plain = m.memory.locate

    def locate(addr, count):
        if LAZY_LOW <= addr and addr + count <= LAZY_HIGH:
            return lazy, addr - LAZY_LOW
        return plain(addr, count)

    m.memory.locate = locate
    return m, heap


def run_case(img, case, patches=None):
    m, heap = machine(img, patches)
    b = R.Builder(m, heap)
    m.memory.put_bytes(R.REPLY, b'\0' * 0x200)
    ex, user = Exchange(b, case).build()
    state_blocks = dict(heap.live)
    m.run(READER, {X.RDI: R.REPLY, X.RSI: user, X.RDX: ex})  # writes the payload, returns nothing
    payload = m.memory.bytes_at(R.REPLY, U.PAYLOAD_SIZE)
    payload_blocks = {a: s for a, s in heap.live.items() if a not in state_blocks}
    rax = m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY})
    R.need(rax == R.OUT, 'selector returned %#x' % rax)
    R.need(all(a not in heap.live for a in payload_blocks), 'payload blocks still live')
    rd = lambda o: m.memory.read(R.OUT + o, 8)  # noqa: E731
    status = m.memory.read(R.OUT + R.STATUS, 2)
    body = m.memory.bytes_at(rd(R.BODY_PTR), rd(R.BODY_LEN))
    R.need(all(heap.live.get(a) == s for a, s in state_blocks.items()), 'state blocks freed')
    return status, body, payload, sorted(payload_blocks.values())


# ---------------------------------------------------------------- cases

DAY = 20_000                    # 2024-10-04
BASE_RATES = (0.00045, 0.00015, 0.0007, 0.0004)
VIP = [  # rates (cross, add, spotCross, spotAdd), cutoff in 10^-6 USD, staking keep factor
    (0.0004, 0.00012, 0.0006, 0.0002, 5_000_000_000_000, 0.9),
    (0.00035, 0.00008, 0.0005, 0.00016, 25_000_000_000_000, 0.8),
    (0.0003, 0.00004, 0.0004, 0.00012, 100_000_000_000_000, 0.7),
    (0.00028, 0.0, 0.00035, 0.0001, 500_000_000_000_000, 0.6),
    (0.00024, 0.0, 0.00025, 0.00006, 7_000_000_000_000_000, 0.5),
]
MM = [(0.005, -0.00001), (0.015, -0.00002), (0.03, -0.00003)]
STAKE = [(0.0001, 0.05), (0.001, 0.1), (0.01, 0.15), (0.1, 0.2), (1.0, 0.3), (5.0, 0.4)]

CASES = [
    ('empty', dict(user=A, today=DAY, base=BASE_RATES, referral=0.04, vip=[], mm=[], stake=[], subs=[],
                   vlm=None, total={}, state=None)),
    ('own volume, stored rates', dict(
        user=A, today=DAY, base=BASE_RATES, referral=0.04, vip=VIP, mm=MM, stake=STAKE, subs=[],
        vlm=(A, {DAY - 15: (7, 9), DAY - 14: (1, 2), DAY - 9: (12_345_678, 300), DAY - 1: (0, 99),
                 DAY: (5, 1_000_000_000_001)}),
        total={DAY - 15: 1, DAY - 14: 3, DAY - 3: 10**12, DAY: 2**53 + 1},
        state=(A, (0.0004, 0.00012, 0.0006, 0.0002), 0.005, 0.9))),
    ('volume of a sub-account', dict(
        user=A, today=DAY, base=BASE_RATES, referral=0.03, vip=VIP[:2], mm=MM[:1],
        stake=[(0.0, 0.25)] + STAKE[2:], subs=[SUB1, SUB2],
        vlm=(SUB2, {DAY - 13: (100, 200), DAY - 2: (2**64 - 1, 1)}), total={DAY - 13: 300},
        state=(SUB1, (0.1, 0.2, 0.3, 0.4), 50.0, 0.5))),
    ('a stored state at a stake row', dict(
        user=B, today=DAY + 400, base=(0.0005, 0.0002, 0.0008, 0.0005), referral=0.0, vip=[], mm=[],
        stake=STAKE, subs=[], vlm=(B, {DAY + 395: (1, 1)}), total={},
        state=(B, (0.00041, -0.00001, 0.0006, 0.0), 1.0, 1.0))),
    ('a level above every row', dict(
        user=B, today=DAY, base=BASE_RATES, referral=0.04, vip=[], mm=[], stake=STAKE, subs=[SUB1],
        vlm=(B, {DAY: (3, 4)}), total={DAY: 7}, state=(B, BASE_RATES, 1e9, 0.25))),
    ('special address', dict(
        user=SPECIAL, today=DAY, base=BASE_RATES, referral=0.04, vip=VIP[:1], mm=[], stake=STAKE,
        subs=[], vlm=(SPECIAL, {DAY - 4: (10, 20)}), total={DAY - 4: 30},
        state=(SPECIAL, (0.1, 0.1, 0.1, 0.1), 5.0, 1.0))),
    ('the other special address', dict(
        user=SPECIAL2, today=DAY, base=BASE_RATES, referral=0.04, vip=[], mm=[], stake=STAKE[:1],
        subs=[SUB1], vlm=None, total={}, state=None)),
    ('dates before 1970, wrapped deque', dict(
        user=D, today=0, base=BASE_RATES, referral=0.04, vip=[], mm=[], stake=[], subs=[],
        vlm=(D, {-16: (1, 1), -14: (2, 3), -7: (4, 5), 0: (6, 7)}), total={-14: 8, 0: 9},
        state=None, kind=(6, 4))),
    ('B-tree day maps', dict(
        user=A, today=DAY, base=BASE_RATES, referral=0.04, vip=VIP, mm=MM, stake=STAKE, subs=[],
        vlm=(A, {DAY - 15: (7, 9), DAY - 14: (1, 2), DAY - 9: (12_345_678, 300), DAY - 1: (0, 99),
                 DAY: (5, 1_000_000_000_001)}),
        total={DAY - 15: 1, DAY - 14: 3, DAY - 3: 10**12, DAY: 2**53 + 1},
        state=(A, (0.0004, 0.00012, 0.0006, 0.0002), 0.005, 0.9), kind='tree')),
    ('mode 2, DEX 0', dict(
        user=A, today=DAY, base=BASE_RATES, referral=0.04, vip=[], mm=[], stake=[], subs=[],
        vlm=(A, {DAY - 1: (11, 22)}), total={DAY - 1: 33}, state=None, mode=2)),
]


def h(v):
    return '%016x' % R.f64(v)


def encode(case):
    """The input as the Rust test reads it: key=value fields joined by ';', rows by '|', parts by ','.
    f64 values are bit patterns in hex, days and amounts decimal, addresses 40 hex digits."""
    c = case
    fields = [
        ('today', str(c['today'])), ('user', c['user']), ('base', ','.join(h(x) for x in c['base'])),
        ('referral', h(c['referral'])),
        ('vip', '|'.join(','.join([h(x) for x in r[:4]] + [str(r[4]), h(r[5])]) for r in c['vip'])),
        ('mm', '|'.join(','.join(h(x) for x in r) for r in c['mm'])),
        ('stake', '|'.join(','.join(h(x) for x in r) for r in c['stake'])),
        ('subs', '|'.join(c['subs'])),
        ('vlm', '' if c['vlm'] is None else '|'.join(
            '%s,%d,%d,%d' % (c['vlm'][0], d, *c['vlm'][1][d]) for d in sorted(c['vlm'][1]))),
        ('total', '|'.join('%d,%d' % (d, c['total'][d]) for d in sorted(c['total']))),
        ('state', '' if c['state'] is None else ','.join(
            [c['state'][0]] + [h(x) for x in c['state'][1]] + [h(c['state'][2]), h(c['state'][3])])),
        ('mode', str(c.get('mode', 0))), ('kind', str(c.get('kind', 'deque')).replace(' ', '')),
    ]
    return ';'.join('%s=%s' % kv for kv in fields)


def generate(img, patches=None):
    rows = []
    for name, case in CASES:
        try:
            status, body, payload, blocks = run_case(img, case, patches)
            out = (str(status), body.decode('utf-8'))
        except (R.Fail, X.Halt, X.EvidenceError, X.Panicked, UnicodeDecodeError) as e:
            out = ('-', 'FAIL: %s' % e)
        rows.append((name, encode(case)) + out)
    return rows


def tsv(rows):
    return 'case\tinput\tstatus\tbody\n' + ''.join('\t'.join(r) + '\n' for r in rows)


ANCHORS = [  # (va, bytes, what)
    (0x297B028, '8b4260', 'today: exchange + 0x60 (u32 NaiveDate)'),
    (0x2C810A6, 'f7deff15f2f98503', 'row date = today - i through add-days slot 0x64e0aa0'),
    (0x2C810E1, '498dbdc8470000', 'sub-account list: map at exchange + 0x47c8'),
    (0x2C81106, '498d85f0030000', 'spot users: map at exchange + 0x3f0'),
    (0x2C812F1, '4180bdf413000000', 'spot lanes doubled when tracker + 0xac is set'),
    (0x2C813B6, '498b8d38130000', 'DEX rows at exchange + 0x1338'),
    (0x2C813E0, '4180bd0a17000002', 'mode byte exchange + 0x170a compared with 2'),
    (0x2C81457, 'f3410f6f8680000000', 'one-entry DEX user map: key at entry + 0x80'),
    (0x2C8176A, '4d8bb550050000', 'exchange spot total at + 0x550'),
    (0x2C818F1, '498bac24f8020000', 'DEX total at DEX + 0x2f8 (first lane)'),
    (0x2C81B37, '660f5e05', 'user lanes divided by 100.0 (0x450270)'),
    (0x2C81B14, 'f20f5e1d', 'exchange volume divided by 100.0 (0x459498)'),
    (0x2ED6648, 'f20f5ee2', 'VIP cutoff divided by 1e6 (0x4599a0)'),
    (0x2ED6816, '48c784249000000001000000', 'stakingDiscountTiers start with one zero pair'),
    (0x2ED67F8, 'f2410f108688000000', 'referralDiscount: tracker + 0x88'),
    (0x3C173BF, '80b8c400000001', 'activeReferralDiscount needs user field r (+0xc4) = 1'),
    (0x3C17564, '4981fdf8029500', 'and less than 0x9502f8 << 8 summed volume'),
    (0x3C18343, '48b8000000000000f03f', 'no stored state: base rates and factor 1.0'),
]
CONSTANTS = [(0x450270, 100.0), (0x459498, 100.0), (0x4599A0, 1e6)]

CONTROLS = [  # (label, address, original byte, new byte)
    ('day range end 14 -> 13 (0x297b035)', 0x297B035, 0x0E, 0x0D),
    ('stake row test ja -> jae (0x297b551)', 0x297B551, 0x77, 0x73),
    ('no leading zero stake pair (0x2ed681e)', 0x2ED681E, 0x01, 0x00),
    ('referral slot +0x88 -> +0x80 (0x2ed67fd)', 0x2ED67FD, 0x88, 0x80),
    ('user lane +0x10 -> +0x08 (0x2c81615 r14)', 0x2C81618, 0x08, 0x00),
    ('row date today - i -> today + ~i (negl -> notl, 0x2c810a7)', 0x2C810A7, 0xDE, 0xD6),
]


def static_checks(img):
    read = lambda va, n: bytes(img.blob[img.offset(va):img.offset(va) + n])  # noqa: E731
    for va, hexbytes, what in ANCHORS:
        raw = bytes.fromhex(hexbytes)
        R.need(read(va, len(raw)) == raw, 'anchor %#x (%s) is %s' % (va, what, read(va, len(raw)).hex()))
        print('anchor %#x %-26s %s' % (va, hexbytes, what))
    for va, value in CONSTANTS:
        R.need(struct.unpack('<d', read(va, 8))[0] == value, 'constant %#x' % va)
        print('constant %#x = %r' % (va, value))
    rel = img.relative()
    for slot, target in ((0x64E6A50, 0x3C18260), (0x64E6DA0, 0x2ED6590), (0x64E6DA8, 0x3C17390),
                         (0x64E0AA0, 0x16290D0), (0x64E4EA8, OVERFLOW)):
        R.need(rel[slot] == target, 'slot %#x' % slot)
        print('slot %#x -> %#x' % (slot, target))
    for at, _, init in LAZY:
        R.need(rel[at] == init, 'lazy %#x' % at)
        print('lazy %#x init %#x, Once word %#x = %d in the image' % (at, init, at + dict(
            (a, s) for a, s, _ in LAZY)[at], img.blob[img.offset(at + dict((a, s) for a, s, _ in LAZY)[at])]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--check', action='store_true')
    a = ap.parse_args()
    img = X.load_image()
    static_checks(img)
    rows = generate(img)
    text = tsv(rows)
    fails = [r for r in rows if r[-1].startswith('FAIL')]
    if a.write:
        OUT_TSV.write_text(text)
    for r in rows:
        print('case %-34s status %s, %d body bytes' % (r[0], r[2], len(r[3])))
    if fails:
        for r in fails:
            print('  ', r[0], r[-1])
        raise SystemExit(1)
    if OUT_TSV.read_text() != text:
        raise SystemExit('states.tsv differs from the interpreted #115 replies')
    print('OK: %d userFees replies from reader 0x297b000; states.tsv sha256 %s'
          % (len(rows), hashlib.sha256(text.encode()).hexdigest()))
    if a.check:
        rejected = 0
        for label, at, orig, new in CONTROLS:
            R.need(img.blob[img.offset(at)] == orig, 'control byte at %#x is %#x' % (at, img.blob[img.offset(at)]))
            changed = sum(1 for x, y in zip(generate(img, {at: new}), rows) if x != y)
            print('  control %-48s changes %d/%d replies' % (label, changed, len(rows)))
            rejected += changed > 0
        if rejected != len(CONTROLS):
            raise SystemExit('a mutation control left every reply unchanged')
        print('OK: %d/%d mutation controls change the replies' % (rejected, len(CONTROLS)))


if __name__ == '__main__':
    main()
