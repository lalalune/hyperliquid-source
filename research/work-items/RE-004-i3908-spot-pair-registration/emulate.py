#!/usr/bin/env python3
"""RE-004 #3908: the spot pair registration 0x2c53850, run from node #115 bytes to its return.

0x2c53850 (FDE ..0x2c5418b) registers the pair (base, quote) at a starting price. Three callers:
spotDeploy's registerSpot guard 0x2c56940 (price 1, sender's address), the enableQuoteToken arm
0x2c52d30 (price from native's USDC pair, zero address; a stub in the packet
RE-004-i3908-quote-token-post-enable) and 0x2c5d4b0 (not run here). Arguments: rdi out, rsi
exchange, rdx sender (20 bytes), rcx &(base, quote), r8 the price (16-byte decimal).

Three entries are run:
  spot    0x2c56940(out, exchange, sender, &(base, quote))
  direct  0x2c53850 with a chosen decimal price
  arm     0x2c52d30 (quote token enable), with 0x2c53850 real instead of stubbed

Everything runs from #115 bytes except: the allocator slots, libc mem*, the panic entries and the
alert 0x4524e40 (recorded); in `arm` the stake requirement 0x2c59480 and the spot price slot
0x64e4e90 of the arm packet; the LazyLock state 0x64f01d8 is served as COMPLETE. The four
fs-relative instructions of 0x23e6390 (std RandomState keys) read a TLS block in the heap.

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / "research/work-items" / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


Q = _load("post_enable_packet", "RE-004-i3908-quote-token-post-enable/emulate.py")
T = _load("register_asset_transfer_packet", "RE-007-i3920-register-asset-transfer/verify.py")
P = Q.P                                 # the enableQuoteToken arm packet

GUARD, REGISTER, ARM = 0x2C56940, 0x2C53850, 0x2C52D30
FDES = {GUARD: 0x2C56A74, REGISTER: 0x2C5418B, 0x3C484F0: 0x3C487FA, 0x2C4E2C0: 0x2C4E548,
        0x23E6390: 0x23E656D, 0x3BE5790: 0x3BE59F9, 0x3BF4FA0: 0x3BF511A, 0x3BF4B00: 0x3BF4C25,
        0x3BFA910: 0x3BFAC09, 0x421E9D0: 0x421ECB4, 0x36C8430: 0x36C8776}
SLOTS = {0x64E7CF0: 0x3C484F0, 0x64E4E38: 0x36C8430, 0x64E6468: 0x421E9D0, 0x64E5AF8: 0x3BF4B00,
         0x64E5050: 0x421B2E0, 0x64E6AD0: 0x3FBB2A0, 0x64E6AC8: 0x3BE5790, 0x64E64A0: 0x3BF4FA0,
         0x64E6050: 0x43BCE50}
ALERT, SINK, MILLIS = 0x4524E40, 0x3FBB2A0, 0x14C2C50
BOOK_NEW, BOOK_NEW_END = 0x23E6390, 0x23E656D
M64 = P.M64
EXCH, H = P.EXCH, P.H
ROW, BOOK = P.ROW, P.BOOK

# fixtures, above the arm packet's (which end at H + 0x38100 + its B-tree nodes)
ARG = H + 0x40000                       # &(base, quote), then the decimal
TLS = H + 0x40100
STAMP = H + 0x40200
FEES = H + 0x40300
USERS = H + 0x41000                     # user rows, token maps, control bytes
PAIRS, ROWS, LISTS, NAMES, BOOKS = H + 0x42000, H + 0x43000, H + 0x46000, H + 0x47000, H + 0x48000
SCRATCH = 0x110000
LIST_CAP = 4
OFF_AUCTION, OFF_USERS, OFF_FEES, OFF_BOOKS = 0x3A80, 0x3F0, 0x5B0, 0x3AD8

SENDERS = {"U": bytes([0x11]) * 20, "V": bytes([0x22]) * 20, "Z": bytes(20), "W": bytes([0x33]) * 20}
# W signs for a validator of the active epoch
# name, sz decimals, wei decimals, listed pairs, deployer
TOKENS = [
    ("USDC", 8, 8, [], None), ("PURR", 0, 5, [0], None), ("AQ", 2, 8, [1], "U"),
    ("BQ", 0, 5, [], "U"), ("CQ", 2, 8, [], "V"), ("DQ", 2, 8, [], None), ("EQ", 8, 8, [], "U"),
    ("FQ", 9, 8, [], "U"), ("GQ", 0, 18, [], None), ("HQ", 0, 19, [2], None),
]
UNIVERSE = [(1, 0), (2, 0), (9, 6)]      # (6, 9) is a duplicate in the other orientation
STATUS = [(0, 0), (2, 0), (5, 1), (6, 0), (8, 0), (9, 0)]      # 5 disabled; 1, 3, 4, 7 absent
PERIOD = 111_600_000                    # 31 h in ms
BUCKET = 16_000
START_MS = PERIOD * BUCKET
# spot pair deploy auction (exchange +0x3a80, 0x40 bytes): tag, price, start, token, floor
AUCTIONS = {
    "none": (2, 0, 0, 0, 0),
    "open": (0, 777, 500_000, 0, 100_000),
    "open2": (0, 777, 500_000, 2, 100_000),
    "paid": (1, 777, 500_000, 0, 100_000),
    "inverted": (0, 777, 99_999, 0, 100_000),
    "free": (0, 777, 0, 0, 0),
    "past": (0, 777, 500_000, 999, 100_000),
    "past_free": (0, 777, 0, 999, 0),
}
# ms from the bucket's start
CLOCKS = {"start": 0, "third": PERIOD // 3 + 1, "end": PERIOD, "late": 5 * PERIOD, "before": -1}
BIG = 10 ** 9
# user -> token -> (total, hold, entry_ntl)
WALLETS = {
    "rich": {"U": {0: (BIG, 7, 1234), 2: (BIG, 0, 99)}, "V": {0: (BIG, 0, 0)}, "W": {0: (BIG, 1, 5)}},
    "one": {"U": {0: (BIG, 0, 4321)}},
    "exact": {"U": {0: (500_000, 0, 0)}},
    "short": {"U": {0: (500_000, 1, 0)}},
    "wrap": {"U": {0: (M64, M64 - 3, 0)}},
    "nobody": {},
}
FEE_MAPS = {"empty": [], "some": [(0, 5), (1, 6)], "full": [(0, M64 - 9)]}


def dec(coefficient, scale, negative=False):
    """The 16-byte decimal of 0x4303f20: flags, high, low, mid words."""
    flags = scale << 16 | (0x80000000 if negative else 0)
    return struct.pack("<IIII", flags, coefficient >> 64, coefficient & 0xFFFFFFFF, coefficient >> 32 & 0xFFFFFFFF)


PRICES = {"0": (0, 0), "1.23456789": (123456789, 8), "1e-8": (1, 8), "1e-9": (1, 9), "1e-11": (1, 11), "1e-12": (1, 12),
          "1.000000001": (1000000001, 9), "1.00000000001": (100000000001, 11), "max": (0x7FFFFFFFFFFFFFFE, 8),
          "max+1": (0x7FFFFFFFFFFFFFFF, 8), "2^96-1": ((1 << 96) - 1, 0)}

INDEXES = list(range(len(TOKENS))) + [999]
# (entry, base, quote, sender, universe, status, auction, clock, wallet, fees, price)
OPS = [("spot", b, q, s, "three", "some", "open", "third", "rich", "some", "-")
       for b in INDEXES for q in INDEXES for s in SENDERS]
OPS += [("spot", b, q, "U", "three", "some", a, c, w, "some", "-")
        for (b, q) in ((2, 8), (1, 2)) for a in AUCTIONS for c in CLOCKS for w in WALLETS]
OPS += [("spot", 2, 8, "U", "three", "some", a, c, "rich", f, "-")
        for a in ("open", "open2", "free") for c in ("start", "third", "end") for f in FEE_MAPS]
OPS += [("spot", b, q, s, u, st, "open", "third", "rich", "empty", "-")
        for (b, q) in ((1, 0), (1, 2), (2, 0), (3, 0)) for s in ("U", "V", "Z")
        for u in ("genesis", "renamed", "99999") for st in ("some", "none")]
OPS += [("spot", b, 0, "Z", "99998", "some", "open", "third", "rich", "empty", "-") for b in (1, 2)]
OPS += [("direct", b, q, "U", "three", "some", "open", "third", "rich", "empty", p)
        for (b, q) in ((2, 8), (3, 0), (3, 2), (6, 0)) for p in PRICES]
OPS += [("direct", b, q, s, "three", "some", "open", "third", "rich", "empty", "1.23456789")
        for (b, q) in ((0, 0), (0, 2), (999, 0), (2, 999), (3, 999)) for s in ("U", "Z")]
OPS += [("arm", n, q, "Z", "-", "-", a, "third", "nobody", r, p)
        for n in Q.NATIVES for q in Q.QUOTES for a in ("open", "none") for r in ("empty", "q") for p in Q.PRICES]


class Text:
    def __init__(self, img, stops):
        sec = img.named[".text"]
        self.lo, self.hi, self.stops = sec["address"], sec["address"] + sec["size"], stops

    def __contains__(self, va):
        return self.lo <= va < self.hi and va not in self.stops


def fs_rows(m):
    """Decode 0x23e6390's fs-relative instructions as accesses to the TLS block."""
    va, seen = BOOK_NEW, 0
    while va < BOOK_NEW_END:
        code = bytes(m.read_code(va, 17))
        if code[0] == 0x64:
            row = X.decode(lambda _va, count: code[1:1 + count], va)

            def shift(operand):
                if operand and operand[0] == "m":
                    if operand[5]:
                        raise X.Halt("rip-relative fs operand")
                    return operand[:4] + (operand[4] + TLS + 0x450,) + operand[5:]
                return operand
            row.a, row.b = shift(row.a), shift(row.b)
            row.size += 1
            row.next += 1
            m.cache[va] = row
            seen += 1
        else:
            row = X.decode(m.read_code, va)
        va = row.next
    if seen != 4:
        raise X.Halt("%d fs-relative instructions in 0x23e6390" % seen)


def setup(patches=None):
    img, m, state = Q.setup(patches)
    rel = img.relative()
    for start, end in FDES.items():
        assert img.exact_fde(start)[1] == end, hex(start)
    for slot, target in SLOTS.items():
        assert rel[slot] == target, hex(slot)
    mem = m.memory
    for slot, target in rel.items():
        mem.statics.setdefault(slot, target)
    del m.calls[REGISTER]                       # real here
    # the empty default row of 0x3bf4fa0, as its constructor 0x3d25c00 leaves it, and its Once
    # (RE-007-i3920-register-asset-charge)
    mem.statics[0x64FD9A8] = 0
    for i, word in enumerate((0, 8, 0, 0, 0, 8, 0, 0, 0, 0)):
        mem.statics[0x64FD958 + 8 * i] = word

    def compare(mm):
        a, b, n = mm.regs[X.RDI], mm.regs[X.RSI], mm.regs[X.RDX]
        diff = next((p - q for p, q in zip(mem.bytes_at(a, n), mem.bytes_at(b, n)) if p != q), 0)
        mm.regs[X.RAX] = diff & M64

    def fill(mm):
        mem.put_bytes(mm.regs[X.RDI], bytes([mm.regs[X.RSI] & 0xFF]) * mm.regs[X.RDX])
        mm.regs[X.RAX] = mm.regs[X.RDI]
    for slot, name in T.L.imports().items():
        hook = {"memset": fill, "bcmp": compare, "memcmp": compare}.get(name.split("@")[0])
        if hook:
            mem.statics[slot] = slot
            m.slots[slot] = hook

    def alert(mm):
        state["alerts"].append("%#x" % mm.regs[X.RSI])
    m.slots[ALERT] = m.calls[ALERT] = alert
    m.real = Text(img, frozenset(m.slots) | frozenset(m.calls))
    fs_rows(m)
    inner = m.step

    def step(row):
        # two 32-bit forms tools/x86_115.py refuses
        if row.op == "cvtsi2sd" and not m.encoding_rex(row) & 8:
            value = m.get(row.b, 4)
            m.set_low(row.a[1], X.to_bits(float(value - (1 << 32) if value >> 31 else value)))
            return row.next
        if row.op == "mul" and row.width == 4:
            product = (m.regs[X.RAX] & 0xFFFFFFFF) * m.get(row.a, 4)
            m.regs[X.RAX], m.regs[X.RDX] = product & 0xFFFFFFFF, product >> 32
            m.cf = m.of = product >> 32 != 0
            m.unsupported_flags.difference_update(("cf", "of"))
            m.unsupported_flags.update(("zf", "sf", "pf"))
            return row.next
        if row.va == SINK:
            capture_event(mm=m, state=state)
        elif row.va == REGISTER:
            args = mem.bytes_at(m.regs[X.RCX], 16)
            state["register"] = "%d/%d/%s" % (*struct.unpack("<QQ", args), mem.bytes_at(m.regs[X.R8], 16).hex())
        return inner(row)
    m.step = step
    return img, m, state


def capture_event(mm, state):
    mem, r = mm.memory, mm.regs
    users, ev = r[X.RSI], r[X.R8]
    ptr, n = mem.read(users + 8, 8), mem.read(users + 16, 8)
    name = mem.bytes_at(mem.read(ev + 16, 8), mem.read(ev + 24, 8)).decode()
    if mem.read(ev, 8) != 0x8000000000000013 or r[X.RDI] != EXCH + 0xB9B or n != 1:
        raise X.Halt("event shape")
    if mem.bytes_at(r[X.RDX], 12) != mem.bytes_at(EXCH + 0x60, 12) or mem.bytes_at(r[X.RCX], 0x20) != bytes(0x20):
        raise X.Halt("event time or context")
    who = next(k for k, v in SENDERS.items() if v == mem.bytes_at(ptr, 20))
    state["event"] = "%s/%s/%016x" % (who, name, mem.read(ev + 32, 8))


def clock_words(m, ms):
    """The 12-byte time of a unix millisecond count, from 0x14c2c50 (period * bucket)."""
    m.memory.put_bytes(STAMP + 0x20, struct.pack("<QQ", 1, ms))
    m.run(MILLIS, {X.RDI: STAMP, X.RSI: STAMP + 0x20})
    return m.memory.bytes_at(STAMP, 12)


def put_vec(mem, at, ptr, n, cap=None):
    for i, v in enumerate((n if cap is None else cap, ptr if (n or cap) else 8, n)):
        mem.write(at + 8 * i, 8, v)


def put_users(mem, wallet):
    """The spot user IndexMap at exchange +0x3f0 (layout of RE-007-i3920-register-asset-transfer)."""
    users = list(wallet.items())
    at = USERS + 0x70 * 8
    hashes = []
    for i, (who, tokens) in enumerate(users):
        row = USERS + 0x70 * i
        mem.put_bytes(row, bytes(0x70))
        for j, (token, words) in enumerate(sorted(tokens.items())):
            mem.put_bytes(at + 32 * j, struct.pack("<QQQQ", token, *words))
        for j, v in enumerate((len(tokens), at, 0, len(tokens))):
            mem.write(row + 8 * j, 8, v)
        at += 0x100
        mem.write(row + 0x28, 8, 8)
        hashes.append(T.sip13(T.K0, T.K1, SENDERS[who]))
        mem.write(row + 0x50, 8, hashes[-1])
        mem.put_bytes(row + 0x58, SENDERS[who])
    ctrl, mask, growth, n = T.EMPTY_GROUP, 0, 0, len(users)
    if n:
        buckets = T.buckets_for(n)
        ctrl = USERS + 0xF00
        cb, slots = T.table_model(hashes, buckets)
        mem.put_bytes(ctrl, bytes(cb))
        for slot, idx in slots.items():
            mem.write(ctrl - 8 * (slot + 1), 8, idx)
        mask, growth = buckets - 1, T.capacity_of(buckets - 1) - n
    for k, v in enumerate((n, USERS if n else 8, n, ctrl, mask, growth, n, T.K0, T.K1)):
        mem.write(EXCH + OFF_USERS + 8 * k, 8, v)


def token_map(mem, at):
    cap, ptr, head, n = (mem.read(at + 8 * i, 8) for i in range(4))
    if cap >> 63:
        raise X.Halt("tree map")
    return [struct.unpack("<QQQQ", mem.bytes_at(ptr + 32 * ((head + j) % cap), 32)) for j in range(n)]


def read_users(mem):
    ptr, n = mem.read(EXCH + OFF_USERS + 8, 8), mem.read(EXCH + OFF_USERS + 16, 8)
    out = {}
    for i in range(n):
        row = ptr + 0x70 * i
        who = next(k for k, v in SENDERS.items() if v == mem.bytes_at(row + 0x58, 20))
        out[who] = {t: w for t, *w in token_map(mem, row)}
        out[who] = {t: tuple(w) for t, w in out[who].items()}
    return out


def read_fees(mem):
    cap, ptr, head, n = (mem.read(EXCH + OFF_FEES + 8 * i, 8) for i in range(4))
    return [struct.unpack("<QQ", mem.bytes_at(ptr + 16 * ((head + j) % cap), 16)) for j in range(n)]


def put_common(m, auction, clock, wallet, fees):
    """The parts the arm packet's state does not hold: TLS keys, users, fees, auction, time."""
    mem = m.memory
    mem.put_bytes(TLS, struct.pack("<QQQ", 0x1111, 0x2222, 1))
    mem.put_bytes(OUT_, b"\xa5" * 0x80)
    for k, v in enumerate((0, 8, 0, T.EMPTY_GROUP, 0, 0, 0, T.K0, T.K1)):
        mem.write(EXCH + 0xD8 + 8 * k, 8, v)            # the empty name alias map
    put_users(mem, WALLETS[wallet])
    entries = FEE_MAPS[fees]
    for j, e in enumerate(entries):
        mem.put_bytes(FEES + 16 * j, struct.pack("<QQ", *e))
    for j, v in enumerate((len(entries), FEES if entries else 8, 0, len(entries))):
        mem.write(EXCH + OFF_FEES + 8 * j, 8, v)
    tag, price, start, token, floor = AUCTIONS[auction]
    mem.put_bytes(EXCH + OFF_AUCTION, struct.pack("<QQQQQQQQ", tag, price, PERIOD, BUCKET, 48, start, token, floor))
    mem.put_bytes(EXCH + 0x60, clock_words(m, START_MS + CLOCKS[clock]))


OUT_ = P.OUT


def put_spot_state(mem, universe, status):
    mem.put_bytes(EXCH, bytes(P.EXCH_SIZE))
    pairs = UNIVERSE if universe == "three" or universe.isdigit() else []
    for i, pair in enumerate(pairs):
        mem.put_bytes(PAIRS + 32 * i, struct.pack("<QQQQ", *pair, 0x55, 0x66))
    for i, (name, sz, wei, listed, deployer) in enumerate(TOKENS):
        row = ROWS + ROW * i
        mem.put_bytes(row, bytes(ROW))
        if universe == "renamed" and name == "PURR":
            name = "PURX"
        listed = listed if pairs else []
        mem.put_bytes(NAMES + 0x20 * i, name.encode())
        put_vec(mem, row + 0x30, NAMES + 0x20 * i, len(name))
        mem.write(row + 0x48, 1, sz)
        mem.write(row + 0x49, 1, wei)
        for j, p in enumerate(listed):
            mem.write(LISTS + 0x40 * i + 8 * j, 8, p)
        put_vec(mem, row + 0x50, LISTS + 0x40 * i, len(listed), len(listed) if i % 2 else LIST_CAP)
        mem.write(row + 0x142, 1, int(deployer is not None))
        mem.put_bytes(row + 0x143, SENDERS[deployer] if deployer else bytes(20))
    # 99998 pairs pass the length test (0x3c484fe) and 99999 do not; the rest of the table is
    # never read, because the pair is already listed (99998) or refused first
    put_vec(mem, EXCH + 0x90, PAIRS, int(universe) if universe.isdigit() else len(pairs))
    put_vec(mem, EXCH + 0xA8, ROWS, len(TOKENS))
    P.put_quote(mem, EXCH + 0x378, STATUS if status == "some" else [])
    P.put_samples(mem, EXCH + 0x358)
    mem.put_bytes(BOOKS, b"\x77" * (BOOK * len(pairs)))
    put_vec(mem, EXCH + OFF_BOOKS, BOOKS, len(pairs))
    # W's validator snapshot (as the arm packet writes it)
    store = EXCH + 0x3F08
    mem.write(store + 0x58, 8, P.EPOCH)
    for i, v in enumerate((1, P.EPOCHS, 0, 1)):
        mem.write(store + 8 * i, 8, v)
    for i, v in enumerate((P.EPOCH, 1, P.VALIDATORS, 0, 1)):
        mem.write(P.EPOCHS + 8 * i, 8, v)
    mem.put_bytes(P.VALIDATORS, bytes(0x60))
    mem.put_bytes(P.VALIDATORS + 0x40, SENDERS["W"])


def snapshot(mem):
    """What a registration can change: pairs, listed pairs, books, auction, users, fees."""
    pairs_ptr, npairs = mem.read(EXCH + 0x98, 8), mem.read(EXCH + 0xA0, 8)
    rows_ptr, nrows = mem.read(EXCH + 0xB0, 8), mem.read(EXCH + 0xB8, 8)
    books_ptr, nbooks = mem.read(EXCH + OFF_BOOKS + 8, 8), mem.read(EXCH + OFF_BOOKS + 16, 8)
    stored = min(npairs, 64)
    return {
        "npairs": npairs,
        "pairs": [mem.bytes_at(pairs_ptr + 32 * i, 32) for i in range(stored)],
        "listed": [[mem.read(mem.read(rows_ptr + ROW * i + 0x58, 8) + 8 * j, 8)
                    for j in range(mem.read(rows_ptr + ROW * i + 0x60, 8))] for i in range(nrows)],
        "books": [mem.bytes_at(books_ptr + BOOK * i, BOOK) for i in range(nbooks)],
        "auction": mem.bytes_at(EXCH + OFF_AUCTION, 0x40),
        "users": read_users(mem), "fees": read_fees(mem),
        "rows": [mem.bytes_at(rows_ptr + ROW * i, 0x50) + mem.bytes_at(rows_ptr + ROW * i + 0x68, ROW - 0x68)
                 for i in range(nrows)],
    }


# exchange words a run may change: pairs Vec, first-enabled and status maps, users, fees, auction
# tag and price, books Vec, reserve accumulators
MUTABLE = [(0x90, 0xA8), (0x358, 0x398), (OFF_USERS, OFF_USERS + 0x48), (OFF_FEES, OFF_FEES + 0x20),
           (OFF_AUCTION, OFF_AUCTION + 0x10), (OFF_BOOKS, OFF_BOOKS + 0x18), (0x4038, 0x4058)]
# a new book: what 0x23e6390 writes, with the hash keys (+0x70, +0x78) and the pointers to the
# static empty table (+0x18/+0x50) blanked; +0x108 the price, +0x110 the pair, +0x118 zero
BOOK_WORDS = {0x08: 8, 0x40: 8, 0x88: 8, 0xB0: 8, 0xD0: 8, 0xF0: 8}


def show_book(img, data):
    words = list(struct.unpack("<36Q", data))
    keys = words[14:16]
    table = struct.unpack("<QQQQ", img.blob[img.offset(0x642EDB0):img.offset(0x642EDB0) + 32])
    if words[3:7] != [T.EMPTY_GROUP, 0, 0, 0] or words[10:14] != words[3:7]:
        raise X.Halt("new book's hash tables %s" % [hex(w) for w in words[3:14]])
    for i, w in enumerate(words):
        if i in range(3, 7) or i in range(10, 16) or i in (0x108 // 8, 0x110 // 8):
            continue
        if w != BOOK_WORDS.get(8 * i, 0):
            raise X.Halt("new book +%#x = %#x (table %s, keys %s)" % (8 * i, w, table, keys))
    return "%d@%d" % (words[0x110 // 8], words[0x108 // 8])


def show_wallets(users):
    return ";".join("%s:%s" % (who, ",".join("%d/%d/%d/%d" % (t, *w) for t, w in sorted(tokens.items())))
                    for who, tokens in sorted(users.items())) or "-"


def changes(img, before, after, when):
    new_pairs = after["pairs"][len(before["pairs"]):]
    if after["pairs"][:len(before["pairs"])] != before["pairs"] or after["rows"] != before["rows"]:
        raise X.Halt("an old pair or a token row changed")
    if after["npairs"] - before["npairs"] != len(new_pairs) or after["books"][:len(before["books"])] != before["books"]:
        raise X.Halt("pairs or old books changed")
    pairs = []
    for data in new_pairs:
        if data[16:28] != when:
            raise X.Halt("pair time")
        pairs.append("%d/%d" % struct.unpack("<QQ", data[:16]))
    listed = ["%d+%s" % (i, "+".join(map(str, new[len(old):])))
              for i, (old, new) in enumerate(zip(before["listed"], after["listed"])) if new != old]
    if any(new[:len(old)] != old for old, new in zip(before["listed"], after["listed"])):
        raise X.Halt("listed pairs lost")
    if before["auction"][0x10:] != after["auction"][0x10:]:
        raise X.Halt("auction schedule changed")
    tag, price = struct.unpack("<QQ", after["auction"][:16])
    return [",".join(pairs) or "-", ",".join(listed) or "-",
            ",".join(show_book(img, b) for b in after["books"][len(before["books"]):]) or "-",
            "%d/%d" % (tag, price), show_wallets(after["users"]),
            ",".join("%d=%d" % f for f in after["fees"]) or "-"]


def outcome_of(mem):
    tag = mem.read(P.OUT, 2)
    if tag == 0xEE:
        return "0xee:" + mem.bytes_at(mem.read(P.OUT + 8, 8), mem.read(P.OUT + 0x10, 8)).decode()
    if tag == 0xFA:
        return "0xfa:%d" % mem.read(P.OUT + 8, 8)
    return "%#x" % tag


def run_case(img, m, state, op, index):
    entry, base, quote, sender, universe, status, auction, clock, wallet, fees, price = op
    mem = m.memory
    state.update(alerts=[], event="-", register="-", mode="real", stake="-", stake_tag=0x1A2, price_pairs=[],
                 enable=False, enabled=False, asked_before=0, price=None)
    reserves = "-"
    if entry == "arm":
        st = P.STATES[0]                        # base_U
        P.put_state(m, state, st)
        pairs = P.pairs_of(st)
        for i, (_n, _sz, _wei, listed, _fee, _dep) in enumerate(P.TOKENS):
            mem.write(P.ROWS + ROW * i + 0x50, 8, len(listed))
        put_vec(mem, EXCH + OFF_BOOKS, P.BOOKS, len(pairs))
        mem.write(EXCH + 0x88, 8, base)
        entries, layout = Q.reserve_kind(fees)
        Q.put_reserves(mem, entries, layout)
        put_common(m, auction, clock, wallet, "empty")
        usdc = [i for i, (b, q) in enumerate(pairs) if b == quote and q == 0][0]
        state.update(prices={usdc: P.scale_of(quote)}, base_price=Q.PRICES[price])
        call = ARM, {X.RDI: P.OUT, X.RSI: EXCH, X.RDX: P.ADDR, X.RCX: quote, X.R8: 0}
    else:
        mem.reset(SCRATCH)
        state["bump"] = P.BUMP
        put_spot_state(mem, universe, status)
        put_common(m, auction, clock, wallet, fees)
        mem.put_bytes(P.ADDR, SENDERS[sender])
        mem.put_bytes(ARG, struct.pack("<QQ", base, quote))
        call = GUARD, {X.RDI: P.OUT, X.RSI: EXCH, X.RDX: P.ADDR, X.RCX: ARG}
        if entry == "direct":
            mem.put_bytes(ARG + 0x10, dec(*PRICES[price]))
            call = REGISTER, dict(call[1])
            call[1][X.R8] = ARG + 0x10
    when = mem.bytes_at(EXCH + 0x60, 12)
    before, block = snapshot(mem), mem.bytes_at(EXCH, P.EXCH_SIZE)
    try:
        m.run(*call)
    except X.Panicked as exc:
        return ["panic:" + str(exc), "-", state["register"]] + ["-"] * 9
    after_block = mem.bytes_at(EXCH, P.EXCH_SIZE)
    for at in range(P.EXCH_SIZE):
        if block[at] != after_block[at] and not any(lo <= at < hi for lo, hi in MUTABLE):
            raise X.Halt("exchange +%#x changed" % at)
    outcome = outcome_of(mem)
    got = changes(img, before, snapshot(mem), when)
    if entry == "arm":
        if when != mem.bytes_at(EXCH + 0x60, 12):
            raise X.Halt("time changed")
        form, rows = Q.read_reserves(mem)
        changed = ["%d=%s" % (k, Q.show_value(v)) for k, v in rows if entries.get(k) != v]
        reserves = "%d:%s" % (len(rows), ";".join(changed) or "-")
        payload = "-"
    else:
        payload = str(mem.read(P.OUT + 8, 8)) if outcome == "0x1a2" else "-"
    return [outcome, payload, state["register"], *got, state["event"],
            ",".join(state["alerts"]) or "-", reserves]


HEADER = ["case", "entry", "base", "quote", "sender", "universe", "status", "auction", "clock", "wallet", "fees",
          "price", "outcome", "pair", "register_call", "new_pairs", "listed", "new_books", "auction_after",
          "wallets_after", "fees_after", "event", "alerts", "reserves_after"]


def table(patches=None, ops=None):
    img, m, state = setup(patches)
    return [[str(i), *map(str, op), *run_case(img, m, state, op, i)] for i, op in enumerate(OPS if ops is None else ops)]


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def fixtures_table():
    lines = ["token\tname\tsz_decimals\twei_decimals\tlisted_pairs\tdeployer"]
    for i, (name, sz, wei, listed, dep) in enumerate(TOKENS):
        lines.append("%d\t%s\t%d\t%d\t%s\t%s" % (i, name, sz, wei, ",".join(map(str, listed)) or "-", dep or "-"))
    lines += ["", "pair\tbase\tquote"] + ["%d\t%d\t%d" % (i, b, q) for i, (b, q) in enumerate(UNIVERSE)]
    lines += ["", "sender\taddress\tvalidator_signer"]
    lines += ["%s\t%s\t%d" % (k, v.hex(), k == "W") for k, v in SENDERS.items()]
    lines += ["", "auction\ttag\tprice\tperiod_ms\tbucket\tstart\ttoken\tfloor"]
    lines += ["%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d" % (k, a[0], a[1], PERIOD, BUCKET, *a[2:]) for k, a in AUCTIONS.items()]
    lines += ["", "clock\tunix_ms"] + ["%s\t%d" % (k, START_MS + v) for k, v in CLOCKS.items()]
    lines += ["", "wallet\tusers"] + ["%s\t%s" % (k, show_wallets(v)) for k, v in WALLETS.items()]
    lines += ["", "fees\tentries"]
    lines += ["%s\t%s" % (k, ",".join("%d=%d" % f for f in v) or "-") for k, v in FEE_MAPS.items()]
    lines += ["", "status\tentries", "some\t" + ",".join("%d=%d" % s for s in STATUS), "none\t-"]
    lines += ["", "price\tcoefficient\tscale"] + ["%s\t%d\t%d" % (k, *v) for k, v in PRICES.items()]
    return "\n".join(lines) + "\n"


def summary(rows):
    out = {}
    for r in rows:
        by = out.setdefault(r[1], {})
        key = "0xfa" if r[12].startswith("0xfa") else r[12]
        by[key] = by.get(key, 0) + 1
    return {"cases": len(rows), "outcomes": {k: dict(sorted(v.items())) for k, v in out.items()},
            "charged": sum(r[21] != "-" for r in rows), "fee_alerts": sum(r[22] != "-" for r in rows),
            "refused_after_append": sum(r[12] != "0x1a2" and r[15] not in ("-",) for r in rows)}


MUTATIONS = [
    ("has-a-pair test inverted (je -> jne at 0x2c53896)", {0x2C53897: 0x85}),
    ("deployer test inverted (je -> jne at 0x2c53a06)", {0x2C53A07: 0x85}),
    ("quote wei decimals +0x49 -> +0x48 (0x2c53b80)", {0x2C53B84: 0x48}),
    ("price rounding mode 1 -> 2 (0x2c53ba6)", {0x2C53BA7: 0x02}),
    ("zero units accepted (je -> jne at 0x2c53bde)", {0x2C53BDF: 0x85}),
    ("refused pair kept (dec -> inc at 0x2c53e11)", {0x2C53E13: 0xC0}),
    ("payment skipped (je -> jne at 0x2c53c5e)", {0x2C53C5F: 0x85}),
    ("auction tag 1 -> 0 (0x2c53ec8)", {0x2C53ECF: 0x00}),
    ("debit flag 1 -> 0 (0x2c53f09)", {0x2C53F0A: 0x00}),
    ("pair cap 99998 -> 99997 (0x3c484fe)", {0x3C48502: 0x9D}),
    ("status test against 0 (0x3c4866b)", {0x3C4866E: 0x00}),
    ("other orientation not a duplicate (je -> jne at 0x3c486f5)", {0x3C486F6: 0x85}),
    ("zero address pays (je -> jne at 0x2c4e307)", {0x2C4E308: 0x75}),
]


def self_test():
    base = render(table())
    status = 0
    if base != (HERE / "cases.tsv").read_text():
        print("cases.tsv differs from a fresh run")
        status = 1
    else:
        print("cases.tsv: %d rows re-derived" % (base.count("\n") - 1))
    for name, patch in MUTATIONS:
        try:
            got = render(table(patch))
            verdict = "changes %d rows" % sum(a != b for a, b in zip(got.splitlines(), base.splitlines())) \
                if got != base else "NO CHANGE"
        except (X.Halt, X.EvidenceError) as exc:
            verdict = "halts (%s)" % exc
        print("patch %s (%s): %s" % (", ".join("%#x=%#04x" % kv for kv in patch.items()), name, verdict))
        if verdict == "NO CHANGE":
            status = 1
    return status


def main(argv=None):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--verify", action="store_true")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    rows = table()
    files = {"cases.tsv": render(rows), "states.tsv": fixtures_table(),
             "summary.json": json.dumps(summary(rows), indent=1, sort_keys=True) + "\n"}
    if a.write:
        for name, text in files.items():
            (HERE / name).write_text(text)
        print(json.dumps(summary(rows), indent=1, sort_keys=True))
        return 0
    bad = [n for n, t in files.items() if (HERE / n).read_text() != t]
    print("verify:", "ok" if not bad else "differs: " + ", ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
