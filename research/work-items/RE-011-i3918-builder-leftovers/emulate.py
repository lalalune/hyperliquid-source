#!/usr/bin/env python3
"""RE-011 #3918: run the transaction-selection loop of the node #115 HyperEVM block builder 0x29a6b90 in the offline
x86-64 interpreter and record what it executes, drops and writes back into the pool it took.

The binary is never executed: tools/x86_115.py interprets its instruction bytes. Per case:

    setup  an empty pool (0, 8, 0, 0, 0) gets one sender -> Vec<pool row> entry per sender through the real
           replace-insert 0x4210ce0 (GOT 0x64e6e30); the real queue build 0x42124c0 (GOT 0x64e6e20) turns it
           into the heap at [rsp+0x1d8] with the case's base fee, exactly as the builder does at 0x29a6e24.
    loop   from the loop head 0x29a6f08 to the loop exit 0x29a86de, all real code (heap pop 0x24b8bb0, heap push
           0x24b94d0, ring search 0x35bf830, tree search 0x4551fd0, remove 0x3ce81a0, replace-insert 0x4210ce0,
           Vec grow 0x43bd240, ...) except these Python hooks:
             0x3d48970  account read: writes tag 1 and the case's nonce at +0x48 (tag 0 for an absent account)
             0x22da790  transaction hash: returns a pointer to 32 zero bytes
             0x29e3f40  transaction drop: recorded (tag, nonce) and nothing freed
             0x29e12d0  revm error drop: no-op
             GOT 0x64dfb10/b38/b20/b30/b28  the five per-type TxEnv fills: no-op
             jemalloc allocate/free/reallocate, libc memcpy/memmove/memset/memcmp
           The revm call 0x29a7bb2 (GOT 0x64e6e38 -> 0x433e7a0) is not entered. There the harness records the
           transaction and applies the case's result: Ok adds gas used to [rsp+0x50] (saturating, as 0x29a8183
           does) and bumps the sender's account nonce, then resumes at the loop head 0x29a6f08; Err stores tag 1
           at [rsp+0x2e0] and resumes with real code at 0x29a7bb8 (the Err arm).
    exit   0x29a86de .. 0x29a89d8 (the prune call), every call stubbed except memcpy: observes the 0x28 bytes
           written into the taken pool's slot ([rsp+0x68]).

    python3 -B emulate.py            # static checks, every case, mutations; compares with cases.tsv
    python3 -B emulate.py --write    # regenerate cases.tsv
"""
import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import (RAX, RBX, RBP, RDI, RDX, RSI, RSP, R12, R13, R14, R15, HEAP_BASE, STACK_TOP, Halt,  # noqa: E402
                     Machine, load_image)

BUILDER, BUILDER_END = 0x29A6B90, 0x29A9E57
LOOP, EXIT, REVM_CALL, ERR_ARM, PRUNE_CALL = 0x29A6F08, 0x29A86DE, 0x29A7BB2, 0x29A7BB8, 0x29A89D8
REPLACE, QUEUE = 0x4210CE0, 0x42124C0
ACCOUNT, TX_HASH, TX_DROP, ERR_DROP = 0x3D48970, 0x22DA790, 0x29E3F40, 0x29E12D0
TXENV_SLOTS = (0x64DFB10, 0x64DFB38, 0x64DFB20, 0x64DFB30, 0x64DFB28)
IMPORTS = {0x64DF508: "memcpy", 0x64DF750: "memset", 0x64DFB50: "memcmp", 0x64DF568: "memmove"}
NONCE_TABLE = 0x602D58      # tx-relative nonce offset per type (0x29a70e4); gas limit is the next qword
GAS_TABLE = 0x6009D4        # jump table selecting the gas-limit slot per type (0x29a7388)
NICHE = 0x8000000000000000
MAX = 0xFFFFFFFFFFFFFFFF
MARK = 0x7700000000
ARENA = HEAP_BASE + 0x1000
F = STACK_TOP - 0x8000      # the builder's rsp inside its loop (frame is 0x1aa8 bytes plus saved registers)
ROW = 0x160                 # pool row: 0x10-byte header, signed transaction at +0x10
POOL_SLOT = HEAP_BASE + 0x800
OTHER_POOL = HEAP_BASE + 0x900


def u64(v):
    return struct.pack("<Q", v & MAX)


class Run(Machine):
    def __init__(self, image, case, patches=None):
        super().__init__(image, patches)
        self.case = case
        self.next_alloc = ARENA
        self.sizes = {}
        self.nonces = dict(case["accounts"])
        self.executed, self.dropped = [], []
        relative = image.relative()
        self.memory.statics.update(relative)
        bss = image.named[".bss"]
        low, high = bss["address"], bss["address"] + bss["size"]
        plain = self.memory.bytes_at

        def bytes_at(addr, count):
            if low <= addr < high and addr not in self.memory.statics:
                return bytes(count)
            return plain(addr, count)
        self.memory.bytes_at = bytes_at
        for i, slot in enumerate(IMPORTS):
            self.memory.statics[slot] = MARK + 0x10 * i
        mem = self.memory
        self.hash_buf = self.bump(32)
        mem.put_bytes(self.hash_buf, bytes(32))

        def alloc(m):
            m.regs[RAX] = self.bump(m.regs[RDI])

        def realloc(m):
            old, size = m.regs[RDI], m.regs[RSI]
            new = self.bump(size)
            mem.copy(new, old, min(size, self.sizes.get(old, 0)))
            m.regs[RAX] = new

        def memcpy(m):
            mem.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memset(m):
            mem.put_bytes(m.regs[RDI], bytes([m.regs[RSI] & 0xFF]) * m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memcmp(m):
            a = mem.bytes_at(m.regs[RDI], m.regs[RDX])
            b = mem.bytes_at(m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)

        def account(m):
            sender = mem.bytes_at(m.regs[RDX], 20)[0]
            out = m.regs[RDI]
            if sender in self.nonces:
                mem.put_bytes(out, u64(1) + u64(0))
                mem.put_bytes(out + 0x48, u64(self.nonces[sender]))
            else:
                mem.put_bytes(out, u64(0) + u64(0))

        def tx_hash(m):
            m.regs[RAX] = self.hash_buf

        def tx_drop(m):
            tag, nonce = read_tx(mem, m.regs[RDI])
            self.dropped.append((tag, nonce))

        def noop(m):
            pass

        slots = {relative[0x64DF480]: alloc, relative[0x64DF4A0]: noop, 0x635A7A0: realloc}
        for i, name in enumerate(IMPORTS.values()):
            slots[MARK + 0x10 * i] = {"memcpy": memcpy, "memset": memset, "memcmp": memcmp, "memmove": memcpy}[name]
        for slot in TXENV_SLOTS:
            slots[relative[slot]] = noop
        self.slots = slots
        self.calls = {0x635A7A0: realloc, ACCOUNT: account, TX_HASH: tx_hash, TX_DROP: tx_drop, ERR_DROP: noop}
        text = image.named[".text"]
        starts = frozenset(s for s in image.starts if text["address"] <= s < text["address"] + text["size"])
        self.real = starts - set(slots) - set(self.calls)
        self.memcpy_hook = slots[MARK]

    def bump(self, size, align=16):
        at = (self.next_alloc + align - 1) & ~(align - 1)
        self.next_alloc = at + max(size, 1)
        self.sizes[at] = size
        if self.next_alloc >= HEAP_BASE + X.HEAP_SIZE:
            raise Halt("arena exhausted")
        return at

    def interpret(self, pc, stops, limit=4_000_000, stub_calls=False):
        while True:
            row = self.cache.get(pc)
            if row is None:
                row = X.decode(self.read_code, pc)
                self.cache[pc] = row
            limit -= 1
            if limit < 0:
                raise Halt("step limit at %#x" % pc)
            self.steps += 1
            if stub_calls and row.op in ("call", "calli"):
                target = row.target if row.op == "call" else self.get(row.a, 8)
                if row.op == "calli" and self.slots.get(target) is self.memcpy_hook:
                    self.push(row.next)
                    self.stub(self.memcpy_hook)
                    pc = self.pop()
                else:
                    self.regs[RAX] = 0
                    self.regs[RDX] = 0
                    pc = row.next
            else:
                pc = self.step(row)
            if pc in stops:
                return pc
            if not (X.STACK_TOP - X.STACK_SIZE <= self.regs[RSP] <= F + 0x1B00):
                raise Halt("stack left the frame at %#x" % pc)

    def call(self, entry, **regs):
        self.regs[RSP] = F - 0x100
        for name, value in regs.items():
            self.regs[getattr(X, name)] = value
        self.push(X.RETURN_SENTINEL)
        self.interpret(entry, {X.RETURN_SENTINEL})
        self.regs[RSP] = F


def read_tx(mem, at):
    tag = struct.unpack("<Q", mem.bytes_at(at, 8))[0]
    if tag > 4:
        return tag, None
    off = NONCE_OFFSETS[tag]
    return tag, struct.unpack("<Q", mem.bytes_at(at + off, 8))[0]


NONCE_OFFSETS = None


def tables(image):
    global NONCE_OFFSETS
    o = image.offset(NONCE_TABLE)
    NONCE_OFFSETS = list(struct.unpack("<5Q", image.blob[o:o + 40]))
    return NONCE_OFFSETS


def make_row(mem, at, tx):
    """tx: dict(type, nonce, gas, fee, tip_cap). Fee at tx+0x40 (type 0) or tx+0x50; tip cap at tx+0x60 (types
    2..4); the layout is the one the queue build 0x42124c0 and the builder's re-push 0x29a754d read."""
    t = tx["type"]
    body = bytearray(ROW)
    struct.pack_into("<QQ", body, 0, 0xC0FFEE, tx["nonce"])           # 0x10-byte header (not read here)
    struct.pack_into("<QQ", body, 0x10, t, 0)
    struct.pack_into("<Q", body, 0x10 + NONCE_OFFSETS[t], tx["nonce"])
    struct.pack_into("<Q", body, 0x10 + NONCE_OFFSETS[t] + 8, tx["gas"])
    fee_at = 0x40 if t == 0 else 0x50
    struct.pack_into("<QQ", body, 0x10 + fee_at, tx["fee"], 0)
    if t >= 2:
        struct.pack_into("<QQ", body, 0x10 + 0x60, tx.get("tip_cap", MAX >> 1), 0)
    mem.put_bytes(at, bytes(body))


def read_pool(mem, at):
    """Decode a pool (L1Map<[u8;20], Vec<row>> ring + count). Returns (form, {sender: [(tag, nonce)...]}, count)."""
    w0, w1, w2, w3, count = struct.unpack("<5Q", mem.bytes_at(at, 40))
    if w0 == NICHE:
        return "tree", None, count
    out = {}
    for i in range(w3):
        r = mem.bytes_at(w1 + 48 * ((w2 + i) % w0), 48)
        _, ptr, n = struct.unpack_from("<3Q", r, 0x18)
        out[r[0]] = [read_tx(mem, ptr + ROW * j + 0x10) for j in range(n)]
    return "ring", out, count


def run_case(image, case, patches=None):
    m = Run(image, case, patches)
    mem = m.memory
    mem.reset()
    m.regs = [0] * 16
    pool, left = F + 0x10, F + 0xA0
    mem.put_bytes(pool, u64(0) + u64(8) + u64(0) + u64(0) + u64(0))
    mem.put_bytes(left, u64(0) + u64(8) + u64(0) + u64(0) + u64(0))
    key, vec = m.bump(32), m.bump(32)
    for sender, txs in case["pool"]:
        rows = m.bump(ROW * max(len(txs), 1))
        for i, tx in enumerate(txs):
            make_row(mem, rows + ROW * i, tx)
        mem.put_bytes(key, bytes([sender]) * 20 + bytes(12))
        mem.put_bytes(vec, u64(len(txs)) + u64(rows) + u64(len(txs)))
        m.call(REPLACE, RDI=pool, RSI=key, RDX=vec)
    m.call(QUEUE, RDI=F + 0x1D8, RSI=pool, RDX=case["base_fee"])
    state = m.bump(0x100)
    for off, value in ((0x128, case["base_fee"]), (0x420, case["gas_limit"]), (0x50, 0), (0x58, state),
                       (0x428, state + 0x20), (0x68, POOL_SLOT), (0x60, POOL_SLOT + 8), (0x4C, 0),
                       (0x410, OTHER_POOL), (0x418, OTHER_POOL)):
        mem.put_bytes(F + off, u64(value))
    mem.put_bytes(POOL_SLOT, u64(0) + u64(8) + u64(0) + u64(0) + u64(0))
    results = dict(case.get("revm", {}))
    pc = LOOP
    while True:
        m.regs[RSP] = F
        m.regs[R15], m.regs[R13], m.regs[R12] = F + 0x450, F + 0x9E0, F + 0x9C0
        m.regs[RBP], m.regs[RBX] = NICHE, struct.unpack("<Q", mem.bytes_at(F + 0x58, 8))[0]
        pc = m.interpret(pc, {REVM_CALL, EXIT})
        if pc == EXIT:
            break
        if m.regs[RSP] != F:
            raise Halt("revm call at another depth")
        sender = mem.bytes_at(F + 0xD0, 20)[0]
        tag, nonce = read_tx(mem, F + 0x9E0)
        gas_limit = struct.unpack("<Q", mem.bytes_at(F + 0x9E0 + NONCE_OFFSETS[tag] + 8, 8))[0]
        outcome = results.get((sender, nonce), ("ok", gas_limit))
        m.executed.append((sender, nonce, outcome[0]))
        if outcome[0] == "ok":
            used = struct.unpack("<Q", mem.bytes_at(F + 0x50, 8))[0] + outcome[1]
            mem.put_bytes(F + 0x50, u64(min(used, MAX)))
            m.nonces[sender] = m.nonces.get(sender, 0) + 1
            pc = LOOP
        else:
            mem.put_bytes(F + 0x2E0, struct.pack("<I", 1))
            pc = ERR_ARM
    queue_form, queue_left, queue_count = read_pool(mem, pool)
    left_form, leftovers, left_count = read_pool(mem, left)
    left_bytes = mem.bytes_at(left, 0x28)
    m.regs[RSP] = F
    m.interpret(EXIT, {PRUNE_CALL}, stub_calls=True)
    written = mem.bytes_at(POOL_SLOT, 0x28)
    return dict(executed=m.executed, dropped=m.dropped, leftovers=leftovers, left_count=left_count,
                left_form=left_form, queue_left=queue_left, queue_form=queue_form,
                written_back=written == left_bytes)


# ---- cases --------------------------------------------------------------------------------------------------

def tx(nonce, fee=100, gas=21000, type=2, tip_cap=None):
    d = dict(type=type, nonce=nonce, gas=gas, fee=fee)
    if tip_cap is not None:
        d["tip_cap"] = tip_cap
    return d


def cases():
    A, B, C, D = 0xA1, 0xB2, 0xC3, 0xD4
    out = [
        ("empty", dict(pool=[], accounts={}, base_fee=10, gas_limit=10**6)),
        ("one-sender-in-order", dict(pool=[(A, [tx(2), tx(0), tx(1)])], accounts={A: 0}, base_fee=10,
                                     gas_limit=10**6)),
        ("absent-account-nonce-0", dict(pool=[(A, [tx(0), tx(1)])], accounts={}, base_fee=10, gas_limit=10**6)),
        ("tips-order-senders", dict(pool=[(A, [tx(0, fee=50)]), (B, [tx(0, fee=90)]), (C, [tx(0, fee=70)])],
                                    accounts={A: 0, B: 0, C: 0}, base_fee=10, gas_limit=10**6)),
        ("next-tx-tip-reorders", dict(pool=[(A, [tx(0, fee=90), tx(1, fee=20)]), (B, [tx(0, fee=50)])],
                                      accounts={A: 0, B: 0}, base_fee=10, gas_limit=10**6)),
        ("equal-tips-by-address", dict(pool=[(A, [tx(0)]), (C, [tx(0)]), (B, [tx(0)])],
                                       accounts={A: 0, B: 0, C: 0}, base_fee=10, gas_limit=10**6)),
        ("tip-cap", dict(pool=[(A, [tx(0, fee=500, tip_cap=5)]), (B, [tx(0, fee=40, tip_cap=1000)])],
                         accounts={A: 0, B: 0}, base_fee=10, gas_limit=10**6)),
        ("nonce-gap-to-leftovers", dict(pool=[(A, [tx(3), tx(2)]), (B, [tx(0)])], accounts={A: 1, B: 0},
                                        base_fee=10, gas_limit=10**6)),
        ("stale-nonces-dropped", dict(pool=[(A, [tx(3), tx(4), tx(5), tx(6)])], accounts={A: 5}, base_fee=10,
                                      gas_limit=10**6)),
        ("fee-below-base-to-leftovers", dict(pool=[(A, [tx(0, fee=5), tx(1, fee=500)]), (B, [tx(0, fee=20)])],
                                             accounts={A: 0, B: 0}, base_fee=10, gas_limit=10**6)),
        ("later-fee-below-base", dict(pool=[(A, [tx(0, fee=50), tx(1, fee=9), tx(2, fee=50)])],
                                      accounts={A: 0}, base_fee=10, gas_limit=10**6)),
        ("fee-equal-base", dict(pool=[(A, [tx(0, fee=10)])], accounts={A: 0}, base_fee=10, gas_limit=10**6)),
        ("block-gas-defers-sender", dict(pool=[(A, [tx(0, fee=90, gas=40000), tx(1, fee=90, gas=50000),
                                                    tx(2, fee=90, gas=10)]),
                                               (B, [tx(0, fee=20, gas=30000)])],
                                         accounts={A: 0, B: 0}, base_fee=10, gas_limit=100000)),
        ("used-gas-not-limit", dict(pool=[(A, [tx(0, gas=60000), tx(1, gas=60000)])], accounts={A: 0},
                                    base_fee=10, gas_limit=100000, revm={(A, 0): ("ok", 30000)})),
        ("too-big-for-empty-block", dict(pool=[(A, [tx(0, gas=200000), tx(1, gas=10)]), (B, [tx(0, fee=20)])],
                                         accounts={A: 0, B: 0}, base_fee=10, gas_limit=100000)),
        ("exact-gas-fits", dict(pool=[(A, [tx(0, gas=60000), tx(1, gas=40000), tx(2, gas=1)])], accounts={A: 0},
                                base_fee=10, gas_limit=100000)),
        ("revm-err-then-gap", dict(pool=[(A, [tx(0), tx(1)]), (B, [tx(0, fee=50)])], accounts={A: 0, B: 0},
                                   base_fee=10, gas_limit=10**6, revm={(A, 0): ("err", 0)})),
        ("tx-types", dict(pool=[(0x10 + t, [tx(7, type=t, fee=100 + t)]) for t in range(5)],
                          accounts={0x10 + t: 7 for t in range(5)}, base_fee=10, gas_limit=10**6)),
        ("many-senders-tree", dict(pool=[((i * 37 + 5) & 0xFF, [tx(0, fee=20 + i)]) for i in range(70)],
                                   accounts={(i * 37 + 5) & 0xFF: 0 for i in range(70) if i % 3},
                                   base_fee=10, gas_limit=21000 * 40)),
    ]
    return out


COLUMNS = ("case", "executed", "dropped", "leftovers", "left_count", "queue_left", "written_back", "input")


def encode_case(case):
    """bf=<base fee>;gl=<block gas limit>;acct=<sender:nonce,...>;pool=<sender:tx,tx|...>;revm=<sender:nonce:gas
    or err,...>; a tx is type/nonce/fee/gas/tip cap (- for types 0 and 1)."""
    def one(t):
        cap = "-" if t["type"] < 2 else str(t.get("tip_cap", MAX >> 1))
        return "%d/%d/%d/%d/%s" % (t["type"], t["nonce"], t["fee"], t["gas"], cap)
    acct = ",".join("%02x:%d" % kv for kv in sorted(case["accounts"].items())) or "-"
    pool = "|".join("%02x:%s" % (s, ",".join(one(t) for t in txs)) for s, txs in case["pool"]) or "-"
    revm = ",".join("%02x:%d:%s" % (s, n, "err" if o[0] == "err" else o[1])
                    for (s, n), o in sorted(case.get("revm", {}).items())) or "-"
    return "bf=%d;gl=%d;acct=%s;pool=%s;revm=%s" % (case["base_fee"], case["gas_limit"], acct, pool, revm)


def fmt(r):
    ex = " ".join("%02x:%d%s" % (s, n, "" if o == "ok" else "!") for s, n, o in r["executed"]) or "-"
    dr = " ".join("%d:%d" % (t, n) for t, n in r["dropped"]) or "-"

    def pool(p, form):
        if p is None:
            return form
        return " ".join("%02x=%s" % (k, ",".join(str(n) for _, n in v)) for k, v in sorted(p.items())) or "-"
    return [ex, dr, pool(r["leftovers"], r["left_form"]), str(r["left_count"]),
            pool(r["queue_left"], r["queue_form"]), str(int(r["written_back"]))]


MUTATIONS = [
    # (address, new byte, description); each must change some case row.
    (0x29A73E1, 0x87, "0x29a73e1 jbe -> ja: the block gas test is inverted"),
    (0x29A73E6, 0x85, "0x29a73e6 je -> jne: the empty-block oversize drop and the deferral swap"),
    (0x29A71EE, 0x84, "0x29a71ee jne -> je: a matching nonce takes the mismatch path"),
    (0x29A76DA, 0x84, "0x29a76da jne -> je: nonce gap and stale nonce swap"),
    (0x29A6F6D, 0x84, "0x29a6f6d jne -> je: a None tip is treated as Some"),
    (0x29A71CB + 2, 0x00, "0x29a71cb leftovers insert redirected (GOT displacement byte)"),
]


def static_checks(image):
    bad = []

    def at(va, n):
        return image.blob[image.offset(va):image.offset(va) + n]

    def rel32(va):
        return va + 5 + struct.unpack("<i", at(va + 1, 4))[0]

    def got(va):
        return va + 6 + struct.unpack("<i", at(va + 2, 4))[0]

    if tuple(image.fde(BUILDER)) != (BUILDER, BUILDER_END):
        bad.append("builder fde")
    rel = image.relative()
    for slot, target in ((0x64E6E30, REPLACE), (0x64E6E20, QUEUE), (0x64E6E38, 0x433E7A0), (0x64E6E68, 0x42114E0)):
        if rel.get(slot) != target:
            bad.append("got %#x" % slot)
    for va in (0x29A71CB, 0x29A76A2, 0x29A7A03):          # the three leftovers inserts into [rsp+0xa0]
        if at(va, 2) != b"\xff\x15" or got(va) != 0x64E6E30:
            bad.append("leftovers insert %#x" % va)
    for va in (0x29A71B8, 0x29A768F, 0x29A79F0):
        if at(va, 8) != bytes.fromhex("488dbc24a0000000"):
            bad.append("leftovers pointer %#x" % va)
    for va, target in ((0x29A6F18, 0x24B8BB0), (0x29A7AA2, 0x24B94D0), (0x29A7CA4, 0x24B94D0),
                       (0x29A75B0, TX_DROP), (0x29A7871, TX_DROP), (0x29A7C03, TX_DROP),
                       (0x29A7120, ACCOUNT), (0x29A7AC0, TX_HASH)):
        if at(va, 1) != b"\xe8" or rel32(va) != target:
            bad.append("call %#x" % va)
    # After the loop: [rsp+0xa0..0xc8] is copied (via [rsp+0x4d0] and [rsp+0x830]) into [r15] = [rsp+0x68].
    if at(0x29A86DE, 8) != bytes.fromhex("0f108424a0000000") or at(0x29A89B7, 5) != bytes.fromhex("f3410f7f07"):
        bad.append("write-back")
    o = image.offset(GAS_TABLE)
    arms = [GAS_TABLE + v for v in struct.unpack("<5i", image.blob[o:o + 20])]
    if arms != [0x29A73BC, 0x29A73B4, 0x29A73A0, 0x29A73AA, 0x29A73A0]:
        bad.append("gas table")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = load_image()
    print("nonce offsets", [hex(v) for v in tables(image)])
    bad = static_checks(image)
    print("static checks: %s" % ("ok" if not bad else "FAILED " + ", ".join(bad)))
    rows, halts = [], 0
    for name, case in cases():
        if args.only and name != args.only:
            continue
        try:
            r = run_case(image, case)
        except (Halt, X.EvidenceError) as exc:
            halts += 1
            print("HALT %s: %s" % (name, exc))
            continue
        rows.append([name] + fmt(r) + [encode_case(case)])
        print("\t".join(rows[-1]))
    if args.only:
        return 0
    detected = 0
    for addr, byte, why in MUTATIONS:
        changed = False
        for (name, case), base in zip(cases(), rows):
            try:
                mrow = [name] + fmt(run_case(image, case, {addr: byte})) + [encode_case(case)]
            except (Halt, X.EvidenceError):
                mrow = None
            if mrow != base:
                changed = True
                break
        detected += changed
        print("mutation %s: %s" % ("detected" if changed else "MISSED", why))
    text = "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)
    print("rows %d, halts %d, mutations detected %d/%d" % (len(rows), halts, detected, len(MUTATIONS)))
    path = HERE / "cases.tsv"
    if args.write:
        path.write_text(text)
        print("wrote", path)
    elif not path.exists() or path.read_text() != text:
        print("cases.tsv differs from a fresh interpretation")
        return 1
    return 0 if not bad and halts == 0 and detected == len(MUTATIONS) else 1


if __name__ == "__main__":
    sys.exit(main())
