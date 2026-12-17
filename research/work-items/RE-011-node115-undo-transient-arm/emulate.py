#!/usr/bin/env python3
"""Execute the transient-storage arm (tag 10) of the node #115 journal undo
dispatcher 0x5be3400, including both table reserves, with tools/x86_115.py
and write exact vectors for the crosscheck of
src/node115-transient-rollback-branches (crosscheck/tests/emulated-undo-transient.txt).

Real #115 code (interpreted from the authenticated ELF, never run natively):
the dispatch of 0x5be3400 through jump table 0x942248 and its tag-10 arm
0x5be372b, the zero-value path 0x5be3340 with the outer lookup 0x5be2460,
the key hasher 0x5be2d40 and the inner erase 0x5be1140, the outer entry
0x5be1e70, the inner restore/insert 0x5be1fd0, the outer reserve 0x5be16e0
(GOT 0x64e6d78) and the inner reserve 0x5be12a0 (GOT 0x64ec280), the shared
in-place rehash 0x5be0cb0 with the outer and inner rehash callbacks 0x5be1b20
and 0x5be1ba0, and the address writer 0x5be2e00. Stubbed, arguments checked:
malloc 0x6355830 (GOT 0x64df480), sdallocx 0x635de30 (GOT 0x64df4a0) and the
memset/memmove imports (GOT 0x64df750/0x64df568). Memory: nested hashbrown
images (outer 0x40-byte buckets: address, 4 padding bytes, inner RawTable,
inner seed; inner 0x40-byte buckets: key, value) built with the binary's
folded-multiply hashes over the synthetic .bss seed of
RE-011-node115-sstore-journaled-db/emulate.py, whose Env this script reuses.

Cases: the 2,400 random cases of the previous version (same RNG stream, so
their logical maps are unchanged), then four targeted families: tables with
no growth left and at most half their capacity used (the in-place rehash,
inner and outer), dense inner tables whose first probe group holds DELETED
but no EMPTY (0x5be20e9) and small inner tables whose first special byte
wraps onto a full bucket (0x5be2214).

Seven instructions are handled locally (the shared decoder is not edited):
`mov rax, fs:[0]` at 0x5be3809 reads a cell holding the synthetic thread
pointer, whose -0x578 word is the foldhash per-thread state the base Env
seeds; `shld rax, r10, cl` at 0x5be2d78 and `shld r11, r10, cl` at 0x5be2e3e
are decoded through their `shrd` twins and run by the shared shld rule;
`movmskps eax, xmm1` at 0x5be3792 packs the four dword sign bits; `psubq
xmm1, xmm0` at 0x5be218d subtracts both qword lanes modulo 2^64; `bsr r9w,
dx` at 0x5be1232 with a zero source leaves r9w (preset to 0x1f at 0x5be122d)
unchanged and sets ZF, as AMD documents and the preset relies on (a nonzero
source runs the shared rule); `pcmpgtb` at 0x5be0d24, 0x5be0d36 and 0x5be0d58
compares signed bytes.

    python3 emulate.py           # write the vectors
    python3 emulate.py --check   # regenerate, compare, run the crate and the code-byte controls

--check runs the crosscheck crate on the committed vectors (must pass) and on
the vectors of every code-byte control (each must be recorded by this
generator, change the vectors and fail the crate).
"""
import argparse
import hashlib
import importlib.util
import os
import random
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-011-node115-sstore-journaled-db/emulate.py"


def load_base():
    spec = importlib.util.spec_from_file_location("re11_journaled_db_emulate", BASE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load_base()
X = B.X
CRATE = HERE / "crosscheck"
VECTORS = CRATE / "tests"
WORK = ROOT / "work/re11-undo-transient-arm"
FILE = "emulated-undo-transient.txt"
FILES = (FILE,)
DISPATCH = 0x5BE3400
OUTER_RESERVE, INNER_RESERVE, IN_PLACE = 0x5BE16E0, 0x5BE12A0, 0x5BE0CB0
REHASH = {0x5BE1B20: "outer", 0x5BE1BA0: "inner"}
ADDRESS_WRITER = 0x5BE2E00
REAL_HERE = frozenset({0x5BE3340, 0x5BE1E70, 0x5BE1FD0, 0x5BE2460, 0x5BE1140, 0x5BE2D40,
                       OUTER_RESERVE, INNER_RESERVE, IN_PLACE, ADDRESS_WRITER} | set(REHASH))
MALLOC, SDALLOCX = 0x6355830, 0x635DE30
MEMSET, MEMMOVE = 0x7E0000030, 0x7E0000040   # synthetic targets of the two import slots
# GOT slots (RELATIVE) and the empty inner-table template the arm copies (0x5be3857, 0x5be3863)
GOT_HERE = {0x64E6D78: OUTER_RESERVE, 0x64EC280: INNER_RESERVE, 0x64BF8C8: B.EMPTY_GROUP,
            0x64DF480: MALLOC, 0x64DF4A0: SDALLOCX}
IMPORTS = {0x64DF750: ("memset", MEMSET), 0x64DF568: ("memmove", MEMMOVE)}
FS_SELF = (0x5BE3809, "66666664488b042500000000")
SHLD_CL = ((0x5BE2D78, "4c0fa5d0"), (0x5BE2E3E, "4d0fa5d3"))
BSR_R9W = (0x5BE1232, "66440fbdca")
MOVMSKPS = (0x5BE3792, "0f50c1")
PSUBQ = (0x5BE218D, "660ffbc8")
PCMPGTB = ((0x5BE0D24, "660f640c0e", 1, 0), (0x5BE0D36, "660f644c0e10", 1, 0x10), (0x5BE0D58, "660f64040e", 0, 0))
HIGH_BITS = (0x454F80, "80" * 16)   # the por operand that turns FULL into DELETED (0x5be0d29, 0x5be0d5d)
S_OUTER, S_INNER = B.S_ACCOUNTS, B.S_STORAGE
ACCOUNTS = 0x7E0000E00   # rsi: an unmapped account map; any read by tag 10 halts
SEED_MUL = 0x5BE3829     # mul rbx: rbx is the stack address foldhash mixes into the seed
FRESH = X.STACK_MARK     # the byte every unused heap byte holds (Memory.reset)


class Fail(Exception):
    pass


def require(condition, label):
    if not condition:
        raise Fail(label)


def capacity(mask):
    return mask if mask < 8 else (mask + 1) // 8 * 7


class Env(B.Env):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        rel = image.relative()
        for slot, target in GOT_HERE.items():
            require(rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
            self.memory.statics[slot] = target
        for slot, (name, target) in IMPORTS.items():
            require(B.import_name(image, slot) == name, "%s import slot %#x" % (name, slot))
            self.memory.statics[slot] = target
        self.m.real = B.REAL | REAL_HERE
        self.m.slots[MALLOC] = self.malloc
        self.m.slots[SDALLOCX] = self.sdallocx
        self.m.slots[MEMSET] = self.memset
        self.m.slots[MEMMOVE] = self.memmove
        code = lambda va, n: image.blob[image.offset(va):image.offset(va) + n]
        for va, raw in (FS_SELF, BSR_R9W, MOVMSKPS, PSUBQ) + SHLD_CL:
            require(code(va, len(raw) // 2).hex() == raw, "local decode site bytes at %#x" % va)
        for va, raw, _, _ in PCMPGTB:
            require(code(va, len(raw) // 2).hex() == raw, "pcmpgtb bytes at %#x" % va)
        require(code(HIGH_BITS[0], 16).hex() == HIGH_BITS[1], "sixteen 0x80 bytes at %#x" % HIGH_BITS[0])
        for va, raw in SHLD_CL:
            twin = bytes.fromhex(raw.replace("0fa5", "0fad")) + bytes(16)
            row = X.decode(lambda at, n, va=va, twin=twin: twin[at - va:at - va + n], va)
            require(row.op == "shrd" and row.target is None and row.size == 4, "shld by cl decodes through its shrd twin")
            row.op = "shld"
            self.m.cache[va] = row
        self.m.cache[MOVMSKPS[0]] = X.Insn(MOVMSKPS[0], 3, "local-movmskps", ("r", X.RAX), ("x", 1), 4)
        self.m.cache[PSUBQ[0]] = X.Insn(PSUBQ[0], 4, "local-psubq", ("x", 1), ("x", 0), 16)
        for va, raw, reg, disp in PCMPGTB:
            self.m.cache[va] = X.Insn(va, len(raw) // 2, "local-pcmpgtb", ("x", reg), ("m", X.RSI, X.RCX, 1, disp, False), 16)
        self.local = {"shld": 0, "bsr-zero": 0, "bsr": 0, "fs": 0, "movmskps": 0, "psubq": 0, "pcmpgtb": 0}
        self.calls_seen = {"outer reserve": 0, "inner reserve": 0, "in-place": 0, "outer rehash": 0,
                           "inner rehash": 0, "address writer": 0}
        shared_step = self.m.step

        def step(row):
            if row.op == "local-movmskps":
                self.local["movmskps"] += 1
                value = self.m.xmm[1]
                self.m.regs[X.RAX] = sum(((value >> (32 * i + 31)) & 1) << i for i in range(4))
                return row.next
            if row.op == "local-psubq":
                self.local["psubq"] += 1
                a, b = self.m.xmm[1], self.m.xmm[0]
                lanes = [((a >> s) - (b >> s)) & B.M64 for s in (0, 64)]
                self.m.xmm[1] = lanes[0] | lanes[1] << 64
                return row.next
            if row.op == "local-pcmpgtb":
                self.local["pcmpgtb"] += 1
                left = self.m.xmm[row.a[1]].to_bytes(16, "little")
                right = self.m.vector(row.b).to_bytes(16, "little")
                signed = lambda v: v - 256 if v & 0x80 else v
                self.m.xmm[row.a[1]] = int.from_bytes(bytes(0xFF if signed(x) > signed(y) else 0
                                                            for x, y in zip(left, right)), "little")
                return row.next
            va = row.va
            if va == BSR_R9W[0]:
                require(row.op == "bsr" and row.width == 2, "bsr r9w, dx")
                if self.m.regs[X.RDX] & 0xFFFF == 0:
                    self.local["bsr-zero"] += 1
                    self.m.zf = True
                    self.m.unsupported_flags.discard("zf")
                    self.m.unsupported_flags.update(("cf", "of", "sf", "pf"))
                    return row.next
                self.local["bsr"] += 1
            elif va in (SHLD_CL[0][0], SHLD_CL[1][0]):
                self.local["shld"] += 1
            elif va == FS_SELF[0]:
                self.local["fs"] += 1
            elif va == SEED_MUL:
                self.stack_seen.append(self.m.regs[X.RBX])
            elif va in (OUTER_RESERVE, INNER_RESERVE):
                self.enter_reserve(va)
            elif va == IN_PLACE:
                self.enter_in_place()
            elif va in REHASH:
                self.calls_seen[REHASH[va] + " rehash"] += 1
            elif va == ADDRESS_WRITER:
                self.calls_seen["address writer"] += 1
            return shared_step(row)
        self.m.step = step
        self.fs_cell = None

    def reset(self):
        super().reset()
        cell = self.arena.alloc(0x10)
        if self.fs_cell is None:
            self.fs_cell = cell
            mem = ("m", None, None, 1, cell, False)
            self.m.cache[FS_SELF[0]] = X.Insn(FS_SELF[0], 12, "mov", ("r", X.RAX), mem, 8)
        require(cell == self.fs_cell, "fixed fs:[0] cell")
        self.memory.write(cell, 8, self.tls_base)
        self.ctx = None
        self.stack_seen = []
        self.blocks = []
        self.reserving = None

    # reserves --------------------------------------------------------------
    def enter_reserve(self, va):
        m = self.m
        which = "outer" if va == OUTER_RESERVE else "inner"
        self.calls_seen[which + " reserve"] += 1
        table, extra, hasher_at, fallible = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX]
        require((table == self.ctx) == (which == "outer"), "reserve receiver")
        require((extra, hasher_at, fallible) == (1, table + 0x20, 1), "reserve arguments")
        require(self.memory.read(table + 16, 8) == 0, "reserve only when no growth is left")
        self.reserving = {"which": which, "table": table, "path": "grow", "mask": self.memory.read(table + 8, 8),
                          "ctrl": self.memory.read(table, 8)}
        self.log.append(("reserve", self.reserving))

    def enter_in_place(self):
        r = self.reserving
        require(r is not None and r["path"] == "grow", "in-place rehash inside one reserve")
        m = self.m
        require(m.regs[X.RDI] == r["table"], "in-place rehash of the reserved table")
        callback = {"outer": 0x5BE1B20, "inner": 0x5BE1BA0}[r["which"]]
        drop = {"outer": 0x5BE0FE0, "inner": 0}[r["which"]]
        require((m.regs[X.RDX], m.regs[X.RCX]) == (callback, drop), "in-place rehash callback and drop")
        self.calls_seen["in-place"] += 1
        r["path"] = "compact"

    def malloc(self, m):
        r = self.reserving
        size = m.regs[X.RDI]
        require(r is not None and r["path"] == "grow" and "block" not in r, "one allocation per growing reserve")
        require(0 < size <= 0x10000, "malloc size %#x" % size)
        at = self.arena.alloc(size, 16)
        r["block"] = (at, size)
        self.blocks.append((at, size))
        self.log.append(("alloc", size, at))
        m.regs[X.RAX] = at

    def memset(self, m):
        r = self.reserving
        dst, value, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        require(r is not None and "block" in r, "memset after the allocation")
        at, size = r["block"]
        require(value == 0xFF and dst + n == at + size and dst - at == (n - 16) * 0x40, "memset fills the new control bytes")
        self.memory.put_bytes(dst, b"\xff" * n)
        m.regs[X.RAX] = dst

    def memmove(self, m):
        r = self.reserving
        require(r is not None and r["path"] == "compact", "memmove inside the in-place rehash")
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        ctrl, buckets = r["ctrl"], r["mask"] + 1
        want = (ctrl + buckets, ctrl, 16) if buckets >= 16 else (ctrl + 16, ctrl, buckets)
        require((dst, src, n) == want, "memmove mirrors the first group")
        self.memory.put_bytes(dst, self.memory.bytes_at(src, n))
        m.regs[X.RAX] = dst

    def sdallocx(self, m):
        self.log.append(("free", m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]))


# ----------------------------------------------------------------------------
# tables


def outer_table(env, ctx):
    return B.Table(env.memory, ctx, 0x40, 20, B.hash_address, S_OUTER)


def inner_table(env, bucket):
    """The inner map of the outer bucket at `bucket` (header +0x18, seed +0x38)."""
    return B.Table(env.memory, bucket + 0x18, 0x40, 32, B.hash_word, env.memory.read(bucket + 0x38, 8))


def validate(env, table):
    """Entries of a table image after checking h2 bytes, mirrors, counters, the
    EMPTY padding of small tables and that every entry is found by its probe."""
    rows = table.entries()
    ctrl, mask, _, _ = table.read()
    if ctrl == B.EMPTY_GROUP:
        return rows
    mem = env.memory
    if mask < 15:
        require(mem.bytes_at(ctrl + mask + 1, 15 - mask) == b"\xff" * (15 - mask), "small-table padding is EMPTY")
    for at, raw in rows:
        index = (ctrl - at) // 0x40 - 1
        h = table.hasher(raw[:table.key_len], table.seed)
        pos, stride = h & mask, 0
        for _ in range((mask + 1) // 16 + 2):
            group = mem.bytes_at(ctrl + pos, 16)
            if index in [(pos + j) & mask for j in range(16) if group[j] == h >> 57]:
                break
            require(0xFF not in group, "an entry is found by its probe sequence")
            stride += 16
            pos = (pos + stride) & mask
        else:
            raise Fail("an entry is found by its probe sequence")
    return rows


def decode_transient(env, ctx):
    """{address: {key: value}} of the nested images, validating every table."""
    out = {}
    for at, raw in validate(env, outer_table(env, ctx)):
        out[raw[:20]] = {r[:32]: r[32:64] for _, r in validate(env, inner_table(env, at))}
    return out


def tables(env, ctx):
    """(header, ctrl, mask) of the outer table and every inner table reachable from ctx."""
    out = [(ctx,) + outer_table(env, ctx).read()[:2]]
    for at, _ in outer_table(env, ctx).entries():
        out.append((at + 0x18,) + inner_table(env, at).read()[:2])
    return out


def regions(env, ctx):
    """Byte ranges of every table image and header reachable from `ctx`."""
    spans = [(ctx, 0x28)]
    for _, ctrl, mask in tables(env, ctx):
        if ctrl != B.EMPTY_GROUP:
            spans.append((ctrl - (mask + 1) * 0x40, (mask + 1) * 0x41 + 16))
    return spans


def put_inner(env, rng, table, members, shape):
    if not members and shape == "singleton":
        table.empty_singleton()
        return
    buckets = {"dense": 32, "wide": 64}.get(shape) or B.buckets_for(len(members) + (0 if shape == "full" else rng.choice((0, 1, 3))))
    table.allocate(env.arena, buckets)
    for key, value in members:
        table.insert(key + B.word_bytes(value))
    if shape == "tombstone":
        table.tombstone(rng)


def outer_row(rng, address):
    raw = bytearray(rng.getrandbits(8) for _ in range(0x40))
    raw[0:20] = address
    raw[0x18:0x38] = struct.pack("<4Q", B.EMPTY_GROUP, 0, 0, 0)
    raw[0x38:0x40] = S_INNER.to_bytes(8, "little")
    return bytes(raw)


def put_outer(env, rng, pools, ctx, chosen, shape):
    outer = outer_table(env, ctx)
    env.memory.write(ctx + 0x20, 8, S_OUTER)
    if not chosen and shape == "singleton":
        outer.empty_singleton()
        return {}
    outer.allocate(env.arena, 32 if shape == "dense" else B.buckets_for(len(chosen) + (0 if shape == "full" else rng.choice((0, 1, 3)))))
    keys = pools["keys"][:B.BASE_KEYS]
    members = {}
    for address in chosen:
        at = outer.insert(outer_row(rng, address))
        kind = rng.random()
        if kind < 0.18:
            inner_shape = rng.choice(("dense", "dense", "wide"))
            pool = pools["keys"]
            n = {"dense": rng.choice((20, 24, 26, 27, 28)), "wide": rng.choice((33, 38, 42))}[inner_shape]
            chosen_keys = rng.sample(pool, n)
        else:
            inner_shape = rng.choice(("singleton", "roomy", "roomy", "full", "tombstone"))
            chosen_keys = rng.sample(keys, rng.choice((0, 1, 1, 2, 3, 5)))
        values = [(k, rng.choice(pools["words"])) for k in chosen_keys]
        put_inner(env, rng, inner_table(env, at), values, inner_shape)
        if inner_shape == "dense" and rng.random() < 0.6:
            inner_table(env, at).tombstone(rng)
        members[address] = chosen_keys
    if shape == "tombstone":
        outer.tombstone(rng)
    return members


def no_growth(env, rng, table):
    """Turn EMPTY buckets into DELETED until no growth is left: a table whose
    next insert reserves; with at most half its capacity used it rehashes in place."""
    ctrl, mask, growth, items = table.read()
    empties = [i for i in range(mask + 1) if env.memory.read(ctrl + i, 1) == 0xFF]
    for i in rng.sample(empties, growth):
        table.set_ctrl(ctrl, mask, i, 0x80)
    table.write(ctrl, mask, 0, items)


def record(rng, address, key, old):
    raw = bytearray(rng.getrandbits(8) for _ in range(0x58))
    raw[0] = 10
    raw[1:21] = address
    raw[0x18:0x38] = key
    raw[0x38:0x58] = B.word_bytes(old)
    return bytes(raw)


# ----------------------------------------------------------------------------
# vectors


def pool_text(pool, raw):
    return "%d" % pool.index(raw) if raw in pool else "x" + raw.hex()


def word_text(pools, raw):
    value = int.from_bytes(raw, "little")
    return "%d" % pools["words"].index(value) if value in pools["words"] else "x" + raw.hex()


def image(env, pools, ctx):
    """Physical image: the outer header and controls, then per full outer bucket
    (ascending index) the row fields and its inner table with its full buckets."""
    mem = env.memory
    outer = outer_table(env, ctx)
    ctrl, mask, growth, items = outer.read()
    controls = "-" if ctrl == B.EMPTY_GROUP else mem.bytes_at(ctrl, mask + 17).hex()
    head = "%x %x %d %d %d %s" % (ctx, ctrl, mask, growth, items, controls)
    rows = {}
    for at, raw in outer.entries():
        slot = (ctrl - at) // 0x40 - 1
        inner = inner_table(env, at)
        c2, m2, g2, i2 = inner.read()
        slots = []
        for at2, r2 in inner.entries():
            slots.append("%d:%s=%s" % ((c2 - at2) // 0x40 - 1, pool_text(pools["keys"], r2[:32]), word_text(pools, r2[32:])))
        body = "%s %s %x %d %d %d %s %s" % (
            raw[20:24].hex(), raw[56:64].hex(), c2, m2, g2, i2,
            "-" if c2 == B.EMPTY_GROUP else mem.bytes_at(c2, m2 + 17).hex(), ",".join(sorted(slots, key=lambda s: int(s.split(":")[0]))) or "-")
        rows[raw[:20]] = (slot, body)
    return head, rows


def image_lines(pools, img, before=None):
    head, rows = img
    tag = "" if before is None else "'"
    lines = ["outer%s %s" % (tag, head)]
    for address, (slot, body) in sorted(rows.items(), key=lambda kv: kv[1][0]):
        same = before is not None and address in before[1] and before[1][address][1] == body
        lines.append("row%s %d %s %s" % (tag, slot, pool_text(pools["addresses"], address), "same" if same else body))
    return lines


def erase_view(env, ctx, address, key):
    """Physical state of the inner table that holds `key` under `address`, or None."""
    for at, raw in outer_table(env, ctx).entries():
        if raw[:20] != address:
            continue
        table = inner_table(env, at)
        ctrl, mask, growth, items = table.read()
        for slot_at, r in table.entries():
            if r[:32] == key:
                slot = (ctrl - slot_at) // 0x40 - 1
                return table, slot, (ctrl, mask, growth, items, env.memory.bytes_at(ctrl, mask + 17))
    return None


def execute(env, pools, case, ctx, null, flag, entry, raw, target, key, old):
    """Run one record through 0x5be3400, check it and return (lines, outcome kinds)."""
    a = env.arena
    env.ctx = None if null else ctx
    before = decode_transient(env, ctx)
    img_before = image(env, pools, ctx)
    view = erase_view(env, ctx, target, key) if old == 0 and not null else None
    spans_before = regions(env, ctx)
    tables_before = tables(env, ctx)
    top = a.top
    snapshot = env.memory.bytes_at(X.HEAP_BASE, top - X.HEAP_BASE)
    tls = env.memory.read(env.tls_base - 0x578, 8)
    env.m.run(DISPATCH, {X.RDI: entry, X.RSI: ACCOUNTS, X.RDX: 0 if null else ctx, X.RCX: flag})
    after_bytes = env.memory.bytes_at(X.HEAP_BASE, top - X.HEAP_BASE)
    changed = {X.HEAP_BASE + i for i in range(len(snapshot)) if snapshot[i] != after_bytes[i]}
    allowed = set()
    if not null:
        for start, size in spans_before + regions(env, ctx):
            allowed.update(range(start, start + size))
        allowed.update(range(env.tls_base - 0x578, env.tls_base - 0x570))
    require(changed <= allowed, "tag 10 wrote outside the transient tables and the thread hash state")
    # bytes the run allocated: only the new blocks may change, and nothing above them
    inside = set()
    for at, size in env.blocks:
        inside.update(range(at, at + size))
    fresh = env.memory.bytes_at(top, a.top + 0x400 - top)
    require(all(b == FRESH for i, b in enumerate(fresh) if top + i not in inside), "writes outside the new blocks")
    require(env.memory.bytes_at(entry, 0x58) == raw, "the record is unchanged")
    after = decode_transient(env, ctx)
    tables_after = tables(env, ctx)
    live = {ctrl - (mask + 1) * 0x40 for _, ctrl, mask in tables_after if ctrl != B.EMPTY_GROUP}
    require({at for at, _ in env.blocks} <= live, "every new block holds a live table")
    for event in env.log:
        if event[0] == "free":
            old_tables = [(c, m) for _, c, m in tables_before if c != B.EMPTY_GROUP and c - (m + 1) * 0x40 == event[1]]
            require(len(old_tables) == 1 and event[1] not in live, "sdallocx releases a replaced table")
    new_tls = env.memory.read(env.tls_base - 0x578, 8)
    seeds = len(env.stack_seen)
    require(seeds <= 1, "at most one seed derivation")
    require(not seeds or (target not in before and target in after), "a seed is derived only for an inserted address")
    require(seeds or new_tls == tls, "the thread hash state changes only with a seed derivation")
    lines = ["case %d %d %d %s" % (case, 0 if null else 1, flag, raw.hex())]
    lines += image_lines(pools, img_before)
    if view is not None:
        table, slot, (ctrl, mask, growth, items, controls) = view
        c2, m2, g2, i2 = table.read()
        lines.append("erase %d %d %d %d %s | %d %d %d %s" % (mask, slot, growth, items, controls.hex(), m2, g2, i2,
                                                           env.memory.bytes_at(c2, m2 + 17).hex()))
    if seeds:
        at = next(at for at, r in outer_table(env, ctx).entries() if r[:20] == target)
        lines.append("seed %016x %016x %016x %016x" % (env.stack_seen[0], tls, new_tls, env.memory.read(at + 0x38, 8)))
    kinds = []
    for event in env.log:
        if event[0] == "reserve":
            lines.append("reserve %s %s" % (event[1]["which"], event[1]["path"]))
            kinds.append("reserve %s %s" % (event[1]["which"], event[1]["path"]))
        elif event[0] == "alloc":
            lines.append("alloc %d %x" % event[1:])
        elif event[0] == "free":
            lines.append("free %x %d %d" % event[1:])
    lines += image_lines(pools, image(env, pools, ctx), img_before)
    lines.append("end")
    if null:
        kind = "null"
    elif old == 0:
        kind = "zero " + ("absent-address" if target not in before else "absent-key" if key not in before[target]
                          else "erase-%02x" % env.memory.read(view[2][0] + view[1], 1))
    else:
        kind = "restore " + ("new-address" if target not in before else "new-key" if key not in before[target]
                             else "existing-key")
    env.finish()
    return lines, [kind] + kinds


def tally(outcomes, kinds, family):
    for kind in kinds:
        outcomes[kind] = outcomes.get(kind, 0) + 1
    outcomes["family " + family] = outcomes.get("family " + family, 0) + 1


def run_cases(env, pools, count, outcomes):
    """The random cases of the previous version, drawn from the same RNG stream."""
    rng = random.Random(0x5BE372B)
    addresses = pools["addresses"][:B.BASE_ADDRESSES]
    lines = []
    for case in range(count):
        env.reset()
        a = env.arena
        ctx = a.alloc(0x28)
        shape = "dense" if rng.random() < 0.05 else rng.choice(("singleton", "roomy", "roomy", "full", "tombstone"))
        if shape == "dense":
            target, chosen = B.adversarial(rng, pools["addresses"], 28 - rng.choice((0, 1, 2)), rng.random() < 0.6,
                                           B.hash_address, S_OUTER)
        else:
            chosen = rng.sample(addresses, rng.choice((0, 0, 1, 1, 2, 3, 5)))
            target = rng.choice(chosen) if chosen and rng.random() < 0.75 else rng.choice(addresses)
        members = put_outer(env, rng, pools, ctx, chosen, shape)
        present = members.get(target, [])
        key = rng.choice(present) if present and rng.random() < 0.65 else rng.choice(pools["keys"][:B.BASE_KEYS])
        old = 0 if rng.random() < 0.5 else rng.choice(pools["words"][1:])
        null = rng.random() < 0.05
        flag = rng.choice((0, 1))
        entry = a.alloc(0x58)
        raw = record(rng, target, key, old)
        env.memory.put_bytes(entry, raw)
        more, kinds = execute(env, pools, case, ctx, null, flag, entry, raw, target, key, old)
        lines += more
        tally(outcomes, kinds, "random")
    return lines


# ----------------------------------------------------------------------------
# targeted families


def home_keys(pools, mask, seed, exclude=()):
    homes = {}
    for k in pools["keys"]:
        if k not in exclude:
            homes.setdefault(B.hash_word(k, seed) & mask, []).append(k)
    return homes


def inner_no_growth(env, rng, pools, half):
    """Inner builder: 8, 16 or 32 buckets, no growth left; `half` items at the in-place limit or below."""
    def build(table):
        buckets = rng.choice((8, 16, 32))
        limit = capacity(buckets - 1) // 2 - 1
        if half:
            n = limit if rng.random() < 0.4 else rng.randrange(0, limit + 1)
        else:
            n = rng.randrange(limit + 1, capacity(buckets - 1) + 1)
        table.allocate(env.arena, buckets)
        keys = rng.sample(pools["keys"], n)
        for k in keys:
            table.insert(k + B.word_bytes(rng.choice(pools["words"])))
        no_growth(env, rng, table)
        build.keys = keys
    build.keys = []
    return build


def inner_deleted_group(env, rng, pools):
    """Inner builder: 32 buckets, no EMPTY byte in the target key's first probe
    group, then one to three full buckets of that group turned DELETED (0x5be20e9)."""
    def build(table):
        include = rng.random() < 0.5
        n = rng.choice((26, 27))
        key, members = B.adversarial(rng, [k for k in pools["keys"]], n, include, B.hash_word, S_INNER)
        table.allocate(env.arena, 32)
        for k in members:
            table.insert(k + B.word_bytes(rng.choice(pools["words"][1:])))
        ctrl, mask, growth, items = table.read()
        home = B.hash_word(key, S_INNER) & mask
        window = [(home + j) & mask for j in range(16)]
        mine = [i for i in window if env.memory.read(ctrl + i, 1) < 0x80]
        for i in rng.sample(mine, rng.choice((1, 1, 2, 3))):
            table.set_ctrl(ctrl, mask, i, 0x80)
            items -= 1
        table.write(ctrl, mask, growth, items)
        build.key = key
        build.keys = members
    return build


def inner_wrap(env, rng, pools):
    """Inner builder: 4 or 8 buckets where every bucket from the target key's
    home to the end, and bucket 0, is full, so the first special byte of the
    probe group lies in the EMPTY padding and wraps onto full bucket 0 (0x5be2214)."""
    def build(table):
        for _ in range(1000):
            buckets = rng.choice((4, 8, 8))
            mask = buckets - 1
            home = 3 if buckets == 4 else rng.randrange(3, 8)
            homes = home_keys(pools, mask, S_INNER)
            need = list(range(home, buckets)) + [0]
            if all(homes.get(h) for h in need) and homes.get(home) and len(homes[home]) > 1:
                break
        else:
            raise Fail("no wrap image")
        key = rng.choice(homes[home])
        fill = [rng.choice([k for k in homes[h] if k != key]) for h in need]
        rng.shuffle(fill)
        table.allocate(env.arena, buckets)
        for k in fill:
            table.insert(k + B.word_bytes(rng.choice(pools["words"])))
        ctrl, mask, growth, items = table.read()
        require(all(env.memory.read(ctrl + i, 1) < 0x80 for i in need), "wrap image fills home..end and bucket 0")
        spare = [i for i in range(1, home) if env.memory.read(ctrl + i, 1) == 0xFF]
        if growth > 1 and spare and rng.random() < 0.5:
            table.set_ctrl(ctrl, mask, rng.choice(spare), 0x80)
            table.write(ctrl, mask, growth - 1, items)
        build.key = key
        build.keys = fill
    return build


def churn(env, rng, table, pool, hasher, seed, make_row):
    """32 buckets filled with 26 or 27 entries (half the time in an adversarial
    order that pushes one entry out of its first probe group), then entries
    erased as DELETED down to at most 13, keeping entries away from their home
    bucket first, and no growth left: the in-place rehash moves and swaps them."""
    n = rng.choice((26, 27))
    if rng.random() < 0.5:
        _, members = B.adversarial(rng, pool, n, True, hasher, seed)
    else:
        members = rng.sample(pool, n)
    table.allocate(env.arena, 32)
    for x in members:
        table.insert(make_row(x))
    ctrl, mask, growth, items = table.read()
    entries = [((ctrl - at) // 0x40 - 1, raw[:table.key_len]) for at, raw in table.entries()]
    shift = {slot: (slot - (hasher(k, seed) & mask)) & mask for slot, k in entries}
    ranked = sorted(entries, key=lambda e: (shift[e[0]] < 16, shift[e[0]] == 0, rng.random()))
    keep = ranked[:rng.randrange(1, capacity(mask) // 2)]
    for slot, _ in entries:
        if all(slot != k[0] for k in keep):
            table.set_ctrl(ctrl, mask, slot, 0x80)
            items -= 1
    table.write(ctrl, mask, growth, items)
    no_growth(env, rng, table)
    return [k for _, k in keep]


def inner_churn(env, rng, pools):
    def build(table):
        build.keys = churn(env, rng, table, pools["keys"], B.hash_word, S_INNER,
                           lambda k: k + B.word_bytes(rng.choice(pools["words"])))
    return build


def grow_wrap(rng, pool, hasher, seed):
    """Three members of a 4-bucket table, in insertion order, whose growth to 8
    buckets places the first two (old index order) on buckets 7 and 0 and sends
    the third (home 7) through the padding onto full bucket 0 (0x5be1a4b)."""
    homes = {}
    for x in pool:
        homes.setdefault(hasher(x, seed) & 7, []).append(x)
    x, a = rng.sample(homes[7], 2)
    b = rng.choice(homes[0])
    return [x, a, b] if rng.random() < 0.5 else [x, b, a]


def inner_grow_wrap(env, rng, pools):
    def build(table):
        keys = grow_wrap(rng, pools["keys"], B.hash_word, S_INNER)
        table.allocate(env.arena, 4)
        for k in keys:
            table.insert(k + B.word_bytes(rng.choice(pools["words"])))
        _, _, growth, items = table.read()
        require(growth == 0 and items == 3, "grow-wrap image")
        build.keys = keys
    return build


def run_targeted(env, pools, first, counts, outcomes):
    rng = random.Random(0x5BE20E9)
    addresses = pools["addresses"][:B.BASE_ADDRESSES]
    lines = []
    case = first
    plan = [(family, counts[family]) for family in FAMILIES]
    for family, count in plan:
        for _ in range(count):
            env.reset()
            a = env.arena
            ctx = a.alloc(0x28)
            env.memory.write(ctx + 0x20, 8, S_OUTER)
            outer = outer_table(env, ctx)
            others = rng.sample(addresses, rng.choice((0, 1, 2, 3)))
            target = rng.choice([x for x in addresses if x not in others])
            builders = {}
            if family in ("outer-churn", "outer-grow-wrap"):
                if family == "outer-churn":
                    chosen = churn(env, rng, outer, [x for x in pools["addresses"] if x != target], B.hash_address,
                                   S_OUTER, lambda x: outer_row(rng, x))
                else:
                    chosen = grow_wrap(rng, [x for x in pools["addresses"] if x != target], B.hash_address, S_OUTER)
                    outer.allocate(a, 4)
                    for address in chosen:
                        outer.insert(outer_row(rng, address))
                for at, raw in outer.entries():
                    keys = rng.sample(pools["keys"][:B.BASE_KEYS], rng.choice((0, 1, 2)))
                    put_inner(env, rng, inner_table(env, at), [(k, rng.choice(pools["words"])) for k in keys],
                              "roomy" if keys else "singleton")
                    builders[raw[:20]] = keys
                if rng.random() < 0.15:
                    target = rng.choice(chosen)
                key = rng.choice(pools["keys"][:B.BASE_KEYS])
                old = rng.choice(pools["words"][1:])
            elif family == "outer-in-place":
                buckets = rng.choice((8, 16, 32))
                limit = capacity(buckets - 1) // 2 - 1
                n = limit if rng.random() < 0.4 else rng.randrange(0, limit + 1)
                pool = pools["addresses"]
                chosen = rng.sample([x for x in pool if x != target], n)
                outer.allocate(a, buckets)
                present = rng.random() < 0.2 and chosen
                if present:
                    target = rng.choice(chosen)
                for address in chosen:
                    at = outer.insert(outer_row(rng, address))
                    keys = rng.sample(pools["keys"][:B.BASE_KEYS], rng.choice((0, 1, 2)))
                    put_inner(env, rng, inner_table(env, at), [(k, rng.choice(pools["words"])) for k in keys],
                              rng.choice(("singleton", "roomy")) if keys else "singleton")
                    builders[address] = keys
                no_growth(env, rng, outer)
                key = rng.choice(pools["keys"][:B.BASE_KEYS])
                old = 0 if rng.random() < 0.1 else rng.choice(pools["words"][1:])
            else:
                if family == "inner-in-place":
                    build = inner_no_growth(env, rng, pools, True)
                elif family == "inner-no-growth":
                    build = inner_no_growth(env, rng, pools, False)
                elif family == "deleted-group":
                    build = inner_deleted_group(env, rng, pools)
                elif family == "inner-churn":
                    build = inner_churn(env, rng, pools)
                elif family == "inner-grow-wrap":
                    build = inner_grow_wrap(env, rng, pools)
                else:
                    build = inner_wrap(env, rng, pools)
                members = others + [target]
                rng.shuffle(members)
                outer.allocate(a, B.buckets_for(len(members) + rng.choice((0, 1, 3))))
                for address in members:
                    at = outer.insert(outer_row(rng, address))
                    if address == target:
                        build(inner_table(env, at))
                        builders[address] = build.keys
                    else:
                        keys = rng.sample(pools["keys"][:B.BASE_KEYS], rng.choice((0, 1, 2, 3)))
                        put_inner(env, rng, inner_table(env, at), [(k, rng.choice(pools["words"])) for k in keys],
                                  rng.choice(("singleton", "roomy", "full")) if keys else "singleton")
                        builders[address] = keys
                if family in ("deleted-group", "wrap"):
                    key = build.key
                    old = 0 if family == "deleted-group" and rng.random() < 0.2 else rng.choice(pools["words"][1:])
                else:
                    present = builders[target]
                    key = rng.choice(present) if present and rng.random() < 0.5 else rng.choice(pools["keys"])
                    old = 0 if rng.random() < 0.1 else rng.choice(pools["words"][1:])
            flag = rng.choice((0, 1))
            entry = a.alloc(0x58)
            raw = record(rng, target, key, old)
            env.memory.put_bytes(entry, raw)
            more, kinds = execute(env, pools, case, ctx, False, flag, entry, raw, target, key, old)
            lines += more
            tally(outcomes, kinds, family)
            case += 1
    return lines


FAMILIES = ("inner-in-place", "inner-no-growth", "outer-in-place", "deleted-group", "wrap", "inner-churn",
            "outer-churn", "inner-grow-wrap", "outer-grow-wrap")
COUNTS = {"cases": 2400, "inner-in-place": 200, "inner-no-growth": 100, "outer-in-place": 150,
          "deleted-group": 150, "wrap": 150, "inner-churn": 150, "outer-churn": 100, "inner-grow-wrap": 50,
          "outer-grow-wrap": 50}


def build(patches=None, counts=COUNTS, image=None, show=False):
    env = Env(image or X.load_image(), patches)
    B.KECCAK = env.keccak_empty
    pools = B.pools()
    outcomes = {}
    cases = run_cases(env, pools, counts["cases"], outcomes)
    cases += run_targeted(env, pools, counts["cases"], counts, outcomes)
    head = ["# 0x5be3400 tag 10 (transient storage) undo with the real reserves 0x5be16e0 / 0x5be12a0",
            "# case n context flag record-hex",
            "# outer header ctrl mask growth items controls|-            (image before the undo)",
            "# row slot address pad seed ictrl imask igrowth iitems icontrols|- slot:key=word,...|-   (one per full outer bucket)",
            "# erase mask slot growth items controls | mask growth items controls",
            "# seed stack state state' inner-seed",
            "# reserve outer|inner grow|compact; alloc bytes ptr; free ptr bytes flags   (in call order)",
            "# outer' ... / row' slot address same|...                    (image after the undo; same = unchanged row and inner table)",
            "# generated by research/work-items/RE-011-node115-undo-transient-arm/emulate.py from node #115",
            "# %s; executed #115 code incl. both reserves; malloc/sdallocx/memset/memmove stubbed" % X.SHA256,
            "seeds %016x %016x %x %016x" % (S_OUTER, B.G_SEED, B.EMPTY_GROUP, B.TLS_COUNTER)]
    head += ["address %d %s" % (i, x.hex()) for i, x in enumerate(pools["addresses"])]
    head += ["key %d %s" % (i, k.hex()) for i, k in enumerate(pools["keys"])]
    head += ["word %d %s" % (i, B.word_bytes(w).hex()) for i, w in enumerate(pools["words"])]
    text = "\n".join(head + cases) + "\n"
    return {FILE: text}, {"outcomes": dict(sorted(outcomes.items())), "steps": env.m.steps,
                          "local_decodes": env.local, "calls": env.calls_seen, "coverage": coverage(env, show),
                          "unexecuted": unexecuted(env)}


# Instructions not executed, as inclusive ranges of instruction starts (--check
# requires exactly these). Reasons in README.md: overflow/allocation-failure and
# unwind paths, nop padding, the finish of an empty foldhash sponge (a fresh
# hasher after one write always holds 0x20 or 0x60 at +0x20), next-group probes
# that need a full 16-byte group in a table at most half full, the in-place
# small-table fix-up, and the key hasher's non-empty-buffer entries.
EXPECTED_MISSING = {
    0x5BE0CB0: ((0x5BE0CD2, 0x5BE0CD4), (0x5BE0DA2, 0x5BE0DA2), (0x5BE0EC5, 0x5BE0EFD), (0x5BE0FBC, 0x5BE0FD1)),
    0x5BE12A0: ((0x5BE13C0, 0x5BE13C9), (0x5BE154E, 0x5BE1550), (0x5BE15E8, 0x5BE1609), (0x5BE1628, 0x5BE1636),
                (0x5BE169F, 0x5BE16D6)),
    0x5BE16E0: ((0x5BE1805, 0x5BE180E), (0x5BE198E, 0x5BE1990), (0x5BE1A28, 0x5BE1A49), (0x5BE1A68, 0x5BE1A76),
                (0x5BE1ADF, 0x5BE1B16)),
    0x5BE1B20: ((0x5BE1B8F, 0x5BE1B9B),),
    0x5BE1BA0: ((0x5BE1C0F, 0x5BE1C1B),),
    0x5BE2D40: ((0x5BE2D5B, 0x5BE2D73), (0x5BE2D9E, 0x5BE2DD0)),
    0x5BE2E00: ((0x5BE2E1C, 0x5BE2E39), (0x5BE2E67, 0x5BE2E81)),
    0x5BE3340: ((0x5BE33BC, 0x5BE33BC),),
    0x5BE1140: (), 0x5BE1E70: (), 0x5BE1FD0: (), 0x5BE2460: (),
}


def check_coverage(missing):
    """The unexecuted instructions of each function are exactly those inside its expected ranges."""
    for va, ranges in EXPECTED_MISSING.items():
        rows = missing["%#x rows" % va]
        want = [r for r in rows if any(lo <= r <= hi for lo, hi in ranges)]
        got = missing["%#x all" % va]
        require(got == want, "unexecuted instructions of %#x: %s" % (va, " ".join("%x" % r for r in got)))
        require(all(lo in rows and hi in rows for lo, hi in ranges), "expected ranges of %#x start and end on instructions" % va)


def coverage(env, show=False):
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for va in sorted({DISPATCH} | REAL_HERE):
        start, end = env.image.exact_fde(va)
        rows = [r.address for r in decoder.disasm(env.image.blob[env.image.offset(start):env.image.offset(end)], start)]
        seen = env.m.seen.intersection(rows)
        out["%#x" % va] = "%d/%d" % (len(seen), len(rows))
        if show:
            out["%#x missing" % va] = " ".join("%x" % r for r in rows if r not in seen)
    return out


def unexecuted(env):
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for va in EXPECTED_MISSING:
        start, end = env.image.exact_fde(va)
        rows = [r.address for r in decoder.disasm(env.image.blob[env.image.offset(start):env.image.offset(end)], start)]
        out["%#x all" % va] = [r for r in rows if r not in env.m.seen]
        out["%#x rows" % va] = rows
    return out


# Code-byte controls: each patch must be recorded by the generator and change the vectors.
CONTROLS = [
    ("zero test requires dword lane 3 nonzero (0x5be3795 xor 0xf -> 0x7)", 0x5BE3795, "83f00f", "83f007"),
    ("outer lookup ignores the address tail (0x5be2505 pcmpeqb xmm5, xmm3 -> xmm5)", 0x5BE2505, "660f74eb", "660f74ed"),
    ("erase always writes DELETED and keeps growth (0x5be124c cmp r8w, 0xf -> 0x0)", 0x5BE124C, "664183f80f", "664183f800"),
    ("restored value's high half from old +0x08 (0x5be37a6)", 0x5BE37A6, "f30f6f4f10", "f30f6f4f08"),
    ("seed multiplier ARBITRARY2 top byte 0xa4 -> 0xa5 (0x5be3836)", 0x5BE3836, "48b9d0319f29223809a4", "48b9d0319f29223809a5"),
    ("outer reserve: in-place only below half capacity (0x5be1733 jbe -> jb)", 0x5BE1733, "762b", "722b"),
    ("inner reserve: in-place only below half capacity (0x5be12f3 jbe -> jb)", 0x5BE12F3, "762b", "722b"),
    ("outer reserve: smallest table 8 buckets (0x5be1755 mov ebx, 4 -> 8)", 0x5BE1755, "bb04000000", "bb08000000"),
    ("inner reserve: smallest table 8 buckets (0x5be1315 mov ebx, 4 -> 8)", 0x5BE1315, "bb04000000", "bb08000000"),
    ("outer reserve: release size + 1 (0x5be1abb add rsi, 0x11 -> 0x12)", 0x5BE1ABB, "4883c611", "4883c612"),
    ("inner insert forgets a DELETED slot of a full group (0x5be20e9 mov r11d, 1 -> 0)", 0x5BE20E9, "41bb01000000", "41bb00000000"),
]


def patched(image, label, va, old, new):
    old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
    require(image.blob[image.offset(va):image.offset(va) + len(old_b)] == old_b, "control anchor " + label)
    require(len(old_b) == len(new_b) and old_b != new_b, "control changes bytes in place " + label)
    return {va + i: b for i, b in enumerate(new_b)}


def build_control(image, control, counts=COUNTS):
    """Vectors of the patched code, or the generator check that rejected it."""
    try:
        return build(patched(image, *control), counts, image)[0], None
    except (Fail, B.Fail, X.Halt, X.EvidenceError, X.Panicked) as error:
        return None, "%s: %s" % (type(error).__name__, error)


def crate_test(cargo, vectors=None):
    """Run the crosscheck crate (optionally on other vectors); return (exit code, failed test names)."""
    env = dict(os.environ, CARGO_TARGET_DIR=str(WORK / "target"))
    env.pop("UNDO_TRANSIENT_VECTORS", None)
    if vectors is not None:
        env["UNDO_TRANSIENT_VECTORS"] = str(vectors)
    command = cargo + ["test", "--offline", "--locked", "--release", "--manifest-path", str(CRATE / "Cargo.toml")]
    process = subprocess.run(command, capture_output=True, text=True, env=env)
    failed = sorted({line.split()[1] for line in process.stdout.splitlines()
                     if line.startswith("test ") and line.endswith("FAILED")})
    return process.returncode, failed


def run_controls(cargo, base):
    """Every patch must be recorded by the generator (not rejected by one of
    its checks), change the vectors and fail the unchanged crate."""
    image = X.load_image()
    WORK.mkdir(parents=True, exist_ok=True)
    results = []
    for index, control in enumerate(CONTROLS):
        texts, error = build_control(image, control)
        require(error is None, "code-byte control rejected by the generator: %s (%s)" % (control[0], error))
        changed = sorted(name for name in texts if texts[name] != base[name])
        require(changed, "code-byte control survived: " + control[0])
        path = WORK / ("control-%d.txt" % index)
        path.write_text(texts[FILE])
        code, failed = crate_test(cargo, path)
        require(code != 0 and failed, "code-byte control passed the crate: " + control[0])
        results.append((control[0], changed, failed))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and run the controls")
    parser.add_argument("--cargo", default="cargo +1.95.0", help="cargo command for the crosscheck crate")
    parser.add_argument("--missing", action="store_true", help="list unexecuted instructions per function")
    args = parser.parse_args()
    texts, stats = build(show=args.missing)
    missing = stats.pop("unexecuted")
    if args.check:
        check_coverage(missing)
        stats["unexecuted"] = "as expected (%d functions)" % len(EXPECTED_MISSING)
        cargo = args.cargo.split()
        for name, text in texts.items():
            require((VECTORS / name).read_text() == text, name + " equals the regenerated emulation")
        code, failed = crate_test(cargo)
        require(code == 0, "crosscheck crate fails on the committed vectors: %s" % failed)
        for label, changed, failed in run_controls(cargo, texts):
            print("control:", label, "->", ", ".join(changed), "; crate fails", ", ".join(failed))
        stats["controls"] = len(CONTROLS)
    else:
        VECTORS.mkdir(parents=True, exist_ok=True)
        for name, text in texts.items():
            (VECTORS / name).write_text(text)
    for name, text in texts.items():
        stats[name] = {"lines": text.count("\n"), "sha256": hashlib.sha256(text.encode()).hexdigest()}
    for key in sorted(stats):
        print(key, stats[key])


if __name__ == "__main__":
    try:
        main()
    except (Fail, B.Fail) as error:
        print("emulate: " + str(error), file=sys.stderr)
        sys.exit(1)
