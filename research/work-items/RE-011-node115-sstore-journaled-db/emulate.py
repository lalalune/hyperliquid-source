#!/usr/bin/env python3
"""Execute node #115 code behind the SSTORE miss path, its journal undo and the
SLOAD handlers with tools/x86_115.py, and write exact vectors for
`src/node115-sstore-journaled`.

Real #115 code (interpreted from the authenticated ELF, never run natively):
cache database 0x5441fe0 with its map entry functions 0x4ef7ce0 / 0x4ef7a20
and account constructors 0x5be5980 / 0x5be5c20; folding reads 0x43c89a0 /
0x43c8f80; undo dispatcher 0x5be3400 (jump table 0x942248, tags 2, 8 and 9)
with lookups 0x5be2230 / 0x5be2350; SLOAD handlers 0x2993ff0 / 0x2993bd0.
Stubbed callees, with their arguments checked: state reads 0x3d48970 /
0x3d48700 (scripted results, logged), slot insert 0x4ef8600 and table
reserves 0x4efcfc0 / 0x5be4ac0 (hashbrown model), memcpy, sdallocx 0x635de30,
the boxed-error drop, panic entry 0x1680c10 and the storage loaders 0x4e33680
/ 0x433bcf0 behind the SLOAD handlers (scripted result byte and slot).
Memory images are synthetic: hashbrown tables built with the binary's
folded-multiply hashes over a synthetic .bss seed. Callees that must not run
(seed init 0x1770b40, lazy init 0x5be5ffa, Arc drop 0x5bde820) halt.

The vectors record what the code did, so that a code-byte control reaches
the crate instead of stopping here: a word, code hash or nonce outside the
pools is written as `x<hex>`, a cache call that touches the null page (a
native SIGSEGV) is written as `fault` and ends its case, the undo heap diff
may cover every field the vector records, and each family-A row records the
skip flag handler A passed to its loader. The unpatched code produces no
`x` value and no fault.

    python3 emulate.py           # write the tests/emulated-*.txt vectors
    python3 emulate.py --check   # regenerate, compare, run code-byte controls
"""
import argparse
import hashlib
import random
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

TESTS = ROOT / "src/node115-sstore-journaled/tests"
M64 = (1 << 64) - 1
G_SEED = 0x2D358DCCAA6C78A5      # synthetic qword of the .bss seed block 0x64ffe90
S_ACCOUNTS = 0x51A7E5EED0C0FFEE  # seed of every synthetic account map (+0x20)
S_STORAGE = 0x0BADC0DE5EED1234   # seed of every synthetic storage map (+0x20)
EMPTY_GROUP = 0x450150
KECCAK_EMPTY_AT = 0x4585A0
TLS_COUNTER = 0x6A09E667F3BCC908
KECCAK_HEX = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
ARC_COUNT = 5

GOT = {
    0x64DFA78: 0x64FFE90, 0x64E6460: 0x43C8F80, 0x64E7060: 0x43C89A0, 0x64EBC80: 0x5BE5980,
    0x64E6C80: 0x5BE5C20, 0x64DF4A0: 0x635DE30, 0x64E6C78: 0x64FDFC0, 0x64DF830: 0x1680C10,
    0x64E6C88: 0x4EFCFC0, 0x64E6C90: 0x5BE4AC0, 0x64E22E8: 0x1770B40, 0x64E4FA8: 0x5BDE820,
    0x64BF8E8: 0x450150, 0x64E6D90: 0x4E33680, 0x64E6D98: 0x433BCF0,
}
MEMCPY_SLOT = 0x64DF508
MEMCPY = 0x7E0000010
DROP_FN = 0x7E0000020
FORBIDDEN = (0x1770B40, 0x5BE5FFA, 0x5BDE820)
# fs:[-0x578] (foldhash per-thread state) in the two constructors: (va, bytes, op, register, load?)
TLS_ROWS = (
    (0x5BE5A36, "644833042588faffff", "xor", X.RAX),
    (0x5BE5A4D, "644889042588faffff", "mov", X.RAX),
    (0x5BE5C8B, "644833042588faffff", "xor", X.RAX),
    (0x5BE5CA7, "644c89342588faffff", "mov", X.R14),
)
REAL = frozenset({0x5441FE0, 0x4EF7CE0, 0x4EF7A20, 0x43C8F80, 0x43C89A0, 0x5BE5980, 0x5BE5C20,
                  0x5BE3400, 0x5BE2230, 0x5BE2350, 0x2993FF0, 0x2993BD0})
ENTRY_FILE = "/home/ubuntu/hl/code_Mainnet/z_vendor/revm-context-interface/src/journaled_state/entry.rs"


class Fail(Exception):
    pass


def require(condition, label):
    if not condition:
        raise Fail(label)


def fold(x, y):
    p = x * y
    return (p & M64) ^ (p >> 64)


def hash_address(raw, seed):
    """0x4ef7ce0 / 0x5be2230: fold(fold(a1 ^ g, a0 ^ seed) ^ a2, g) over 20 bytes."""
    a0, a1, a2 = struct.unpack_from("<QQI", raw)
    return fold(fold(a1 ^ G_SEED, a0 ^ seed) ^ a2, G_SEED)


def hash_word(raw, seed):
    """0x4ef7a20 / 0x4ef8600 / 0x5be2350: fold(fold(k1 ^ g, k0 ^ seed) ^ k2, k3 ^ g)."""
    k0, k1, k2, k3 = struct.unpack_from("<4Q", raw)
    return fold(fold(k1 ^ G_SEED, k0 ^ seed) ^ k2, k3 ^ G_SEED)


def word_bytes(value):
    return value.to_bytes(32, "little")


def capacity(mask):
    return mask if mask < 8 else (mask + 1) // 8 * 7


class Arena:
    def __init__(self, memory):
        self.memory, self.top = memory, X.HEAP_BASE

    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += size
        require(self.top <= X.HEAP_BASE + X.HEAP_SIZE, "arena exhausted")
        return at


class Table:
    """A hashbrown RawTable image; the header is ctrl, mask, growth_left, items (seed at +0x20 is the owner's)."""

    def __init__(self, memory, header, size, key_len, hasher, seed):
        self.memory, self.header, self.size = memory, header, size
        self.key_len, self.hasher, self.seed = key_len, hasher, seed

    def read(self):
        r = self.memory.read
        return r(self.header, 8), r(self.header + 8, 8), r(self.header + 16, 8), r(self.header + 24, 8)

    def write(self, ctrl, mask, growth, items):
        w = self.memory.write
        w(self.header, 8, ctrl)
        w(self.header + 8, 8, mask)
        w(self.header + 16, 8, growth)
        w(self.header + 24, 8, items)

    def empty_singleton(self):
        self.write(EMPTY_GROUP, 0, 0, 0)

    def allocate(self, arena, buckets):
        base = arena.alloc(buckets * self.size + buckets + 16)
        ctrl = base + buckets * self.size
        self.memory.put_bytes(ctrl, b"\xff" * (buckets + 16))
        self.write(ctrl, buckets - 1, capacity(buckets - 1), 0)

    def set_ctrl(self, ctrl, mask, index, value):
        self.memory.write(ctrl + index, 1, value)
        self.memory.write(ctrl + ((index - 16) & mask) + 16, 1, value)

    def insert_slot(self, ctrl, mask, h):
        pos, stride = h & mask, 0
        while True:
            group = self.memory.bytes_at(ctrl + pos, 16)
            special = [j for j in range(16) if group[j] & 0x80]
            if special:
                index = (pos + special[0]) & mask
                if not self.memory.read(ctrl + index, 1) & 0x80:
                    first = self.memory.bytes_at(ctrl, 16)
                    index = next(j for j in range(16) if first[j] & 0x80)
                return index
            stride += 16
            pos = (pos + stride) & mask

    def insert(self, raw):
        ctrl, mask, growth, items = self.read()
        require(ctrl != EMPTY_GROUP, "insert into the empty singleton")
        h = self.hasher(raw[:self.key_len], self.seed)
        index = self.insert_slot(ctrl, mask, h)
        old = self.memory.read(ctrl + index, 1)
        require(old in (0xFF, 0x80), "insert slot is EMPTY or DELETED")
        require(old == 0x80 or growth > 0, "insert without growth left")
        self.set_ctrl(ctrl, mask, index, h >> 57)
        self.memory.put_bytes(ctrl - (index + 1) * self.size, raw)
        self.write(ctrl, mask, growth - (old & 1), items + 1)
        return ctrl - (index + 1) * self.size

    def tombstone(self, rng):
        ctrl, mask, growth, items = self.read()
        empties = [i for i in range(mask + 1) if self.memory.read(ctrl + i, 1) == 0xFF]
        if growth > 1 and empties:
            self.set_ctrl(ctrl, mask, rng.choice(empties), 0x80)
            self.write(ctrl, mask, growth - 1, items)

    def entries(self):
        ctrl, mask, growth, items = self.read()
        if ctrl == EMPTY_GROUP:
            require((mask, growth, items) == (0, 0, 0), "empty singleton header")
            return []
        out = []
        for i in range(mask + 1):
            c = self.memory.read(ctrl + i, 1)
            require(self.memory.read(ctrl + ((i - 16) & mask) + 16, 1) == c, "control mirror")
            if not c & 0x80:
                at = ctrl - (i + 1) * self.size
                raw = self.memory.bytes_at(at, self.size)
                require(c == self.hasher(raw[:self.key_len], self.seed) >> 57, "control byte is h2")
                out.append((at, raw))
        require(len(out) == items, "items count")
        specials = sum(1 for i in range(mask + 1) if self.memory.read(ctrl + i, 1) == 0x80)
        require(growth == capacity(mask) - items - specials, "growth_left accounting")
        return out


def buckets_for(count):
    if count < 4:
        return 4
    if count < 8:
        return 8
    return 1 << (count * 8 // 7 - 1).bit_length()


def simulate(hashes, buckets):
    """Control bytes and positions after inserting `hashes` into a fresh table (no deletions)."""
    mask = buckets - 1
    ctrl, where = [0xFF] * buckets, []
    for h in hashes:
        pos, stride = h & mask, 0
        while True:
            free = [j for j in range(16) if ctrl[(pos + j) & mask] & 0x80]
            if free:
                index = (pos + free[0]) & mask
                break
            stride += 16
            pos = (pos + stride) & mask
        ctrl[index] = h >> 57
        where.append(index)
    return ctrl, where


def adversarial(rng, pool, n, include, hasher, seed):
    """A target and n members of `pool` (with or without it), in an insertion
    order whose 32-bucket table has no EMPTY byte in the target's first probe
    group and keeps the target outside it, so the real probe takes its
    next-group step. Not every target admits such a table; others are tried."""
    hashes = {x: hasher(x, seed) for x in pool}
    for _ in range(20000):
        target = rng.choice(pool)
        h = hashes[target]
        window = {((h & 31) + j) & 31 for j in range(16)}
        members = rng.sample([x for x in pool if x != target], n - include) + ([target] if include else [])
        rng.shuffle(members)
        ctrl, where = simulate([hashes[m] for m in members], 32)
        if all(ctrl[i] != 0xFF for i in window) and not (include and where[members.index(target)] in window):
            return target, members
    raise Fail("no adversarial insertion order")


# ----------------------------------------------------------------------------
# pools


def near_miss(rng, base, positions, hasher, seed, size):
    """Variants of `base` differing only at byte `pos` (or, if no single byte
    works, at `pos` and its neighbour in the same 8-byte limb) whose control
    byte (h2) equals the base's, so a real probe must compare the full key."""
    want = hasher(base, seed) >> 57
    out = []
    for pos in positions:
        other = pos ^ 1
        found = None
        for high in range(256):
            for value in range(256):
                cand = bytearray(base)
                cand[pos] = value
                if high:
                    cand[other] = base[other] ^ high
                if bytes(cand) != base and hasher(bytes(cand), seed) >> 57 == want:
                    found = bytes(cand)
                    break
            if found:
                break
        require(found is not None, "no h2 near miss at byte %d" % pos)
        out.append(found)
    return out


DENSE_FILL = 32
BASE_ADDRESSES, BASE_KEYS = 11, 12


def pools():
    rng = random.Random(0x115C1)
    base = bytes(rng.getrandbits(8) for _ in range(20))
    addresses = [base]
    addresses += near_miss(rng, base, (0, 9, 16, 19), hash_address, S_ACCOUNTS, 20)
    addresses += [bytes(rng.getrandbits(8) for _ in range(20)) for _ in range(3)]
    p3 = bytes(19) + b"\x03"
    addresses += [p3, bytes(16) + b"\x03\x00\x00\x00", bytes(18) + b"\x01\x03"]
    key = bytes(rng.getrandbits(8) for _ in range(32))
    keys = [key] + near_miss(rng, key, (0, 8, 16, 31), hash_word, S_STORAGE, 32)
    keys += [bytes(32), b"\xff" * 32] + [bytes(rng.getrandbits(8) for _ in range(32)) for _ in range(3)]
    words = [0, 1, M64, (1 << 256) - 1, 1 << 255] + [rng.getrandbits(256) for _ in range(5)] + [rng.getrandbits(64)]
    hashes = [None, bytes(32)] + [bytes(rng.getrandbits(8) for _ in range(32)) for _ in range(3)]
    nonces = [0, 1, M64, rng.getrandbits(64), 7]
    # fillers for dense (32-bucket, 26..28-item) tables, whose probes can need a second group
    addresses += [bytes(rng.getrandbits(8) for _ in range(20)) for _ in range(DENSE_FILL)]
    keys += [bytes(rng.getrandbits(8) for _ in range(32)) for _ in range(DENSE_FILL)]
    return {"addresses": addresses, "keys": keys, "words": words, "hashes": hashes, "nonces": nonces}


# ----------------------------------------------------------------------------
# machine


class Env:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = X.Machine(image, patches)
        self.memory = self.m.memory
        self.memory.reset()
        rel = image.relative()
        for slot, target in GOT.items():
            require(rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
            self.memory.statics[slot] = target
        require(import_name(image, MEMCPY_SLOT) == "memcpy", "memcpy import slot")
        self.memory.statics[MEMCPY_SLOT] = MEMCPY
        self.memory.statics[0x64FFE90] = G_SEED
        self.memory.statics[0x64FFE90 + 0x30] = 2   # seed block initialised; 0x1770b40 must not run
        self.m.real = REAL
        self.m.calls = {0x3D48970: self.account_read, 0x3D48700: self.storage_read, 0x4EF8600: self.slot_insert}
        self.m.slots = {MEMCPY: self.memcpy, 0x635DE30: self.dealloc, DROP_FN: self.drop,
                        0x4EFCFC0: self.reserve_accounts, 0x5BE4AC0: self.reserve_storage, 0x1680C10: self.panic}
        for loader in (0x4E33680, 0x433BCF0):
            self.m.slots[loader] = lambda m, loader=loader: self.loader(m, loader)
        for va in FORBIDDEN:
            self.m.calls[va] = self.forbidden
            self.m.slots[va] = self.forbidden
        self.empty_group = image.blob[image.offset(EMPTY_GROUP):image.offset(EMPTY_GROUP) + 16]
        require(self.empty_group == b"\xff" * 16, "static empty control group")
        self.keccak_empty = image.blob[image.offset(KECCAK_EMPTY_AT):image.offset(KECCAK_EMPTY_AT) + 32]
        require(self.keccak_empty.hex() == KECCAK_HEX, "keccak256 of empty input at 0x4585a0")
        self.used = X.HEAP_SIZE
        self.tls_base = None

    def reset(self):
        self.memory.reset(min(X.HEAP_SIZE, self.used + 0x100))
        self.arena = Arena(self.memory)
        tls = self.arena.alloc(0x600)
        if self.tls_base is None:
            self.tls_base = tls + 0x600
            for va, raw, op, reg in TLS_ROWS:
                code = self.image.blob[self.image.offset(va):self.image.offset(va) + 9]
                require(code.hex() == raw, "TLS instruction bytes at %#x" % va)
                mem = ("m", None, None, 1, self.tls_base - 0x578, False)
                pair = (("r", reg), mem) if op == "xor" else (mem, ("r", reg))
                self.m.cache[va] = X.Insn(va, 9, op, pair[0], pair[1], 8)
        require(self.tls_base == tls + 0x600, "fixed TLS block")
        self.memory.write(self.tls_base - 0x578, 8, TLS_COUNTER)
        self.arc = self.arena.alloc(0x10)
        self.memory.write(self.arc, 8, ARC_COUNT)
        self.memory.statics[0x64FDFC0] = self.arc        # LazyLock<Bytecode> pointer
        self.memory.statics[0x64FDFC8] = 0               # initialised state dword
        self.log, self.drops = [], []
        self.reads = None
        self.expect = None

    def finish(self):
        self.used = self.arena.top - X.HEAP_BASE

    # stubs -----------------------------------------------------------------
    def forbidden(self, m):
        raise X.Halt("forbidden callee reached")

    def memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        require(n in (0x88, 0x8C), "memcpy length %#x" % n)
        m.memory.copy(dst, src, n)
        m.regs[X.RAX] = dst

    def dealloc(self, m):
        self.drops.append(("free", m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]))

    def drop(self, m):
        self.drops.append(("box", m.regs[X.RDI]))

    def panic(self, m):
        path, line, column = self.image.location(m.regs[X.RDI], self.image.relative())
        require(path == ENTRY_FILE, "panic Location file")
        raise X.Panicked((line, column))

    def write_error(self, out, sub):
        mem = self.memory
        mem.write(out, 8, 2)
        mem.write(out + 8, 8, sub)
        if sub == 2:
            box, vtable = self.arena.alloc(0x10), self.arena.alloc(0x10)
            mem.write(box, 8, vtable)
            mem.write(vtable, 8, DROP_FN)
            mem.write(out + 0x10, 8, box)
            return ("box", box)
        if sub >= 3:
            cap = (sub - 3) * 24
            ptr = self.arena.alloc(0x10)
            mem.write(out + 0x10, 8, cap)
            mem.write(out + 0x18, 8, ptr)
            return ("free", ptr, cap, 0) if cap else None
        return None

    def account_read(self, m):
        out, inner, at = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        require(inner == self.inner + 0x20, "account read receiver")
        address = m.memory.bytes_at(at, 20)
        kind, payload = self.reads.account(address)
        expect = None
        if kind == "M":
            m.memory.write(out, 8, 0)
        elif kind == "F":
            balance, code_hash, nonce = payload
            m.memory.write(out, 8, 1)
            m.memory.put_bytes(out + 8, word_bytes(balance))
            m.memory.put_bytes(out + 0x28, code_hash)
            m.memory.write(out + 0x48, 8, nonce)
        else:
            expect = self.write_error(out, payload)
        self.log.append(("A", address, None, kind, payload, expect))

    def storage_read(self, m):
        out, inner, arg = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        require(inner == self.inner + 0x1230, "storage read receiver")
        key, address = m.memory.bytes_at(arg, 32), m.memory.bytes_at(arg + 32, 20)
        kind, payload = self.reads.storage(address, key)
        expect = None
        if kind == "M":
            m.memory.write(out, 8, 0)
        elif kind == "F":
            m.memory.write(out, 8, 1)
            m.memory.put_bytes(out + 8, word_bytes(payload))
        else:
            expect = self.write_error(out, payload)
        self.log.append(("S", address, key, kind, payload, expect))

    def slot_insert(self, m):
        out, table, key_at, value_at = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX]
        t = Table(m.memory, table, 0x40, 32, hash_word, m.memory.read(table + 0x20, 8))
        require(t.read() == (EMPTY_GROUP, 0, 0, 0), "slot insert into the fresh account map")
        t.allocate(self.arena, 4)
        t.insert(m.memory.bytes_at(key_at, 32) + m.memory.bytes_at(value_at, 32))
        m.memory.write(out, 8, 0)
        self.log.append(("insert", m.memory.bytes_at(key_at, 32), m.memory.bytes_at(value_at, 32)))

    def reserve(self, m, size, key_len, hasher):
        table, extra, hasher_at, fallible = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX]
        require((extra, hasher_at, fallible) == (1, table + 0x20, 1), "reserve arguments")
        t = Table(m.memory, table, size, key_len, hasher, m.memory.read(table + 0x20, 8))
        ctrl, mask, growth, items = t.read()
        require(growth == 0, "reserve only when no growth is left")
        rows = [raw for _, raw in t.entries()]
        t.allocate(self.arena, buckets_for(items + 1))
        for raw in rows:
            t.insert(raw)
        self.log.append(("reserve", size))

    def loader(self, m, entry):
        """Storage loader behind a SLOAD handler: checks the argument block
        {account, journal +0x288, warm map +0x2e0, database +0x398, txid,
        address} and the key, returns the scripted byte in dl and the slot
        pointer in rax (an unmapped pointer when skipped)."""
        e = self.expect
        require(e is not None and e["loader"] == entry, "loader %#x called once, by its handler" % entry)
        self.expect = None
        block, key_at, rdx = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        r = self.memory.read
        got = (r(block, 8), r(block + 8, 8), r(block + 0x10, 8), r(block + 0x18, 8), r(block + 0x20, 4),
               self.memory.bytes_at(block + 0x24, 20))
        require(got == e["block"], "loader argument block")
        require(rdx >> 8 == 0, "skip flag is a zero-extended byte")
        require(self.memory.bytes_at(key_at, 32) == e["key"], "loader key is the stack top")
        dl = e["script"](rdx)
        self.log.append(("L", rdx, dl))
        m.regs[X.RAX] = 0x10 if dl == 2 else e["slot"]
        m.regs[X.RDX] = (CLOBBER & ~0xFF) | dl
        m.keep_rdx = True

    def reserve_accounts(self, m):
        self.reserve(m, 0xA0, 20, hash_address)

    def reserve_storage(self, m):
        self.reserve(m, 0x40, 32, hash_word)


def import_name(image, slot):
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    for where, kind, _, symbol in image.relocations():
        if where == slot and kind == 6:
            name = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * symbol)[0]
            start = dynstr["offset"] + name
            return image.blob[start:image.blob.index(b"\0", start)].decode()
    return None


# ----------------------------------------------------------------------------
# folding reads 0x43c89a0 / 0x43c8f80

ERROR_SUBS = (0, 1, 2, 3, 4, 9)


class Scripted:
    """Per-call read results drawn from one list in call order."""

    def __init__(self, accounts, storages):
        self.accounts, self.storages = list(accounts), list(storages)

    def account(self, address):
        require(self.accounts, "unscripted account read")
        return self.accounts.pop(0)

    def storage(self, address, key):
        require(self.storages, "unscripted storage read")
        return self.storages.pop(0)


class Random:
    def __init__(self, rng, pool, weights):
        self.rng, self.pool, self.weights = rng, pool, weights

    def result(self, found):
        kind = self.rng.choices("MFE", self.weights)[0]
        if kind == "M":
            return "M", None
        if kind == "E":
            return "E", self.rng.choice(ERROR_SUBS)
        return "F", found()

    def info(self):
        p, r = self.pool, self.rng
        code = r.choice(p["hashes"]) or KECCAK
        return (r.choice(p["words"]), code, r.choice(p["nonces"]))

    def account(self, address):
        return self.result(self.info)

    def storage(self, address, key):
        return self.result(lambda: self.rng.choice(self.pool["words"]))


KECCAK = None


def read_text(kind, payload, pools):
    if kind == "M":
        return "M"
    if kind == "E":
        return "E%d" % payload
    if isinstance(payload, tuple):
        return "F" + info_text(pools, payload)
    return "F" + word_text(pools, payload)


def run_reads(env, pools):
    rng = random.Random(0x43C89A0)
    lines = []
    reads = []
    infos = [(pools["words"][i % len(pools["words"])], KECCAK if i % 3 == 0 else pools["hashes"][1 + i % 4],
              pools["nonces"][i % len(pools["nonces"])]) for i in range(6)]
    account_kinds = [("M", None)] + [("F", info) for info in infos] + [("E", s) for s in ERROR_SUBS]
    storage_kinds = [("M", None)] + [("F", w) for w in pools["words"]] + [("E", s) for s in ERROR_SUBS]
    for a_kind in account_kinds:
        for s_kind in storage_kinds:
            reads.append(("S", a_kind, s_kind))
        reads.append(("B", a_kind, None))
    for case, (fn, a_kind, s_kind) in enumerate(reads):
        address = rng.choice(pools["addresses"])
        key = rng.choice(pools["keys"])
        env.reset()
        env.inner = env.arena.alloc(0x1300)
        env.reads = Scripted([a_kind], [s_kind] if s_kind else [])
        out = env.arena.alloc(0x60)
        at = env.arena.alloc(0x20)
        env.memory.put_bytes(at, address)
        if fn == "S":
            key_at = env.arena.alloc(0x20)
            env.memory.put_bytes(key_at, key)
            rax = env.m.run(0x43C89A0, {X.RDI: out, X.RSI: env.inner, X.RDX: at, X.RCX: key_at})
            require(rax == out, "storage read returns out")
            result = word_text(pools, int.from_bytes(env.memory.bytes_at(out, 32), "little"))
        else:
            rax = env.m.run(0x43C8F80, {X.RDI: out, X.RSI: env.inner, X.RDX: at})
            require(rax == out, "basic read returns out")
            tag = env.memory.read(out, 8)
            require(tag in (0, 1), "Option tag")
            if tag:
                require(env.memory.read(out + 0x50, 8) == 0 and env.memory.read(out + 0x58, 4) == 0, "zeroed code fields")
                info = (int.from_bytes(env.memory.bytes_at(out + 8, 32), "little"), env.memory.bytes_at(out + 0x28, 32),
                        env.memory.read(out + 0x48, 8))
                result = read_text("F", info, pools)
            else:
                result = "none"
        log = "".join(entry[0] for entry in env.log)
        require(all(entry[1] == address for entry in env.log) and all(e[2] in (None, key) for e in env.log), "read arguments")
        drops = drop_text(env)
        lines.append("%s %d %d %s %s | %s %s %s" % (fn, index_of(pools["addresses"], address), index_of(pools["keys"], key),
                                                    read_text(*a_kind, pools), read_text(*s_kind, pools) if s_kind else "-",
                                                    result, log, drops))
        env.finish()
    return lines


def index_of(pool, value, what="pool value"):
    require(value in pool, what + " outside the pool")
    return pool.index(value)


def word_index(pools, value):
    return index_of(pools["words"], value, "word")


def word_text(pools, value):
    """Pool index of a word, or `x<64 hex digits>` (big-endian) outside the pool."""
    return "%d" % pools["words"].index(value) if value in pools["words"] else "x%064x" % value


def hash_text(pools, code):
    """Code-hash pool index (0 is the 0x4585a0 literal), or `x<32 bytes hex>` outside the pool."""
    if code == KECCAK:
        return "0"
    return "%d" % pools["hashes"].index(code) if code in pools["hashes"] else "x" + code.hex()


def nonce_text(pools, nonce):
    return "%d" % pools["nonces"].index(nonce) if nonce in pools["nonces"] else "x%016x" % nonce


def info_text(pools, info):
    balance, code, nonce = info
    return "%s/%s/%s" % (word_text(pools, balance), hash_text(pools, code), nonce_text(pools, nonce))


# A read or write in the null page faults natively (SIGSEGV); the emulator
# reports it as a Halt naming the address.
NULL_PAGE = 0x1000
OUTSIDE = re.compile(r"(?:read outside every mapping|write outside stack and heap): (0x[0-9a-f]+)")


def null_page_fault(error):
    match = OUTSIDE.fullmatch(str(error))
    return match is not None and int(match.group(1), 16) < NULL_PAGE


def drop_text(env):
    """Error payload drops: each error result's expected drop must occur once, in order, and nothing else."""
    expected = [entry[5] for entry in env.log if entry[0] in ("A", "S") and entry[5] is not None]
    require(env.drops == expected, "error payload drops %r != %r" % (env.drops, expected))
    return ",".join("box" if d[0] == "box" else "free%d" % d[2] for d in env.drops) or "-"


# ----------------------------------------------------------------------------
# cache database 0x5441fe0


def put_db_account(env, pools, table, address, state, info, slots, rng, shape):
    """One 0xa0-byte account bucket: address, 4 pad bytes, DbAccount (storage map, info, state +0x80)."""
    raw = bytearray(b"\xa5" * 0xA0)
    raw[0:20] = address
    balance, code, nonce = info
    raw[0x18 + 0x20:0x18 + 0x28] = S_STORAGE.to_bytes(8, "little")
    raw[0x18 + 0x28:0x18 + 0x48] = word_bytes(balance)
    raw[0x18 + 0x48:0x18 + 0x68] = code
    raw[0x18 + 0x68:0x18 + 0x70] = nonce.to_bytes(8, "little")
    raw[0x18 + 0x70:0x18 + 0x78] = bytes(8)
    raw[0x18 + 0x78:0x18 + 0x7C] = bytes(4)
    raw[0x18 + 0x80] = state
    at = table.insert(bytes(raw))
    storage = Table(env.memory, at + 0x18, 0x40, 32, hash_word, S_STORAGE)
    if not slots and shape == "singleton":
        storage.empty_singleton()
        return
    if shape == "dense":
        buckets = 32
    else:
        buckets = buckets_for(len(slots) + (0 if shape == "full" else rng.choice((0, 1, 3))))
    storage.allocate(env.arena, buckets)
    for key, value in slots:
        storage.insert(key + word_bytes(value))
    if shape == "tombstone":
        storage.tombstone(rng)
    if shape == "full":
        # fill to capacity (growth_left 0) with further pool keys, so a vacant slot reserves first
        spare = [k for k in pools["keys"] if k not in [key for key, _ in slots]]
        while storage.read()[2]:
            storage.insert(spare.pop(rng.randrange(len(spare))) + word_bytes(rng.choice(pools["words"])))


def decode_cache(env, pools, db):
    table = Table(env.memory, db + 0x18, 0xA0, 20, hash_address, S_ACCOUNTS)
    require(env.memory.read(db + 0x38, 8) == S_ACCOUNTS, "account map seed unchanged")
    accounts = []
    for at, raw in table.entries():
        acct = at + 0x18
        storage = Table(env.memory, acct, 0x40, 32, hash_word, env.memory.read(acct + 0x20, 8))
        slots = sorted((index_of(pools["keys"], r[:32]), word_text(pools, int.from_bytes(r[32:64], "little")))
                       for _, r in storage.entries())
        balance = int.from_bytes(env.memory.bytes_at(acct + 0x28, 32), "little")
        code = env.memory.bytes_at(acct + 0x48, 32)
        nonce = env.memory.read(acct + 0x68, 8)
        state = env.memory.read(acct + 0x80, 1)
        require(state in (0, 1, 2, 3), "state byte")
        code_ptr = env.memory.read(acct + 0x70, 8)
        require(code_ptr in (0, env.arc), "code field")
        accounts.append((index_of(pools["addresses"], raw[:20]), state, info_text(pools, (balance, code, nonce)), slots,
                         code_ptr == env.arc))
    return sorted(accounts)


def account_text(a):
    slots = ",".join("%d=%s" % s for s in a[3]) or "-"
    return "%d %d %s %s" % (a[0], a[1], a[2], slots)


def run_cache(env, pools, count, dense=False, first=0, stats=None):
    rng = random.Random(0x5441FE0 + dense)
    lines = []
    keys = pools["keys"][:9]
    addresses = pools["addresses"][:8]
    if dense:
        keys = keys + pools["keys"][BASE_KEYS:]
        addresses = addresses + pools["addresses"][BASE_ADDRESSES:]
    stats = {} if stats is None else stats
    for case in range(first, first + count):
        env.reset()
        a = env.arena
        db = a.alloc(0xA0)
        env.inner = a.alloc(0x1300)
        env.memory.write(db + 0x90, 8, env.inner)
        before_db = env.memory.bytes_at(db, 0xA0)
        table = Table(env.memory, db + 0x18, 0xA0, 20, hash_address, S_ACCOUNTS)
        env.memory.write(db + 0x38, 8, S_ACCOUNTS)
        target = target_key = None
        if dense:
            include = rng.random() < 0.6
            n = 28 - rng.choice((0, 1, 2) if include else (1, 2))
            target, chosen = adversarial(rng, addresses, n, include, hash_address, S_ACCOUNTS)
        else:
            n = rng.choice((0, 0, 1, 1, 2, 3, 4, 6))
            chosen = rng.sample(addresses, n)
        shape = "dense" if dense else rng.choice(("roomy", "roomy", "full", "tombstone"))
        if n == 0 and rng.random() < 0.3:
            table.empty_singleton()
        elif dense:
            table.allocate(a, 32)
        else:
            extra = 0 if shape == "full" else rng.choice((0, 1, 2, 5))
            table.allocate(a, buckets_for(n + extra))
        init = []
        for address in chosen:
            state = rng.choice((0, 1, 2, 3, 3, 1))
            code = rng.choice(pools["hashes"]) or KECCAK
            info = (rng.choice(pools["words"]), code, rng.choice(pools["nonces"]))
            if address == target:
                state = rng.choice((1, 3))
                has_key = rng.random() < 0.5
                target_key, members = adversarial(rng, keys, 28 - rng.choice((0, 1, 2) if has_key else (1, 2)), has_key,
                                                  hash_word, S_STORAGE)
                slots = [(k, rng.choice(pools["words"])) for k in members]
                storage_shape = "dense"
            elif dense and rng.random() < 0.1:
                slots = [(k, rng.choice(pools["words"])) for k in rng.sample(keys, 28 - rng.choice((0, 1, 2)))]
                storage_shape = "dense"
            else:
                slots = [(k, rng.choice(pools["words"])) for k in rng.sample(keys, rng.choice((0, 0, 1, 2, 3, 5)))]
                storage_shape = rng.choice(("singleton", "roomy", "full", "tombstone"))
            put_db_account(env, pools, table, address, state, info, slots, rng, storage_shape)
            init.append(address)
        if shape == "tombstone":
            table.tombstone(rng)
        if shape == "full" and n:
            spare = [x for x in pools["addresses"][:8] if x not in chosen]
            while table.read()[2]:
                address = spare.pop(rng.randrange(len(spare)))
                put_db_account(env, pools, table, address, rng.choice((0, 1, 2, 3)), (0, KECCAK, 0), [], rng, "singleton")
                init.append(address)
        if target and target_key is None:
            target_key = rng.choice(keys)
        before = decode_cache(env, pools, db)
        weights = rng.choice(((6, 3, 1), (2, 6, 2), (1, 1, 1), (0, 1, 0), (1, 0, 0), (0, 0, 1)))
        env.reads = Random(rng, pools, weights)
        calls = []
        fault = False
        for call in range(rng.choice((1, 1, 2, 3, 4))):
            if init and rng.random() < 0.7:
                address = rng.choice(init)
            else:
                address = rng.choice(addresses)
            key = rng.choice(keys)
            if target and not call:
                address, key = target, target_key
            out, at, key_at = a.alloc(0x20), a.alloc(0x20), a.alloc(0x20)
            env.memory.put_bytes(at, address)
            env.memory.put_bytes(key_at, key)
            start = len(env.log)
            try:
                env.m.run(0x5441FE0, {X.RDI: out, X.RSI: db, X.RDX: at, X.RCX: key_at})
                fault = False
            except X.Halt as error:
                if not null_page_fault(error):
                    raise
                fault = True
            value = int.from_bytes(env.memory.bytes_at(out, 32), "little")
            reads = []
            for entry in env.log[start:]:
                if entry[0] == "A":
                    reads.append("A%d=%s" % (index_of(pools["addresses"], entry[1]), read_text(entry[3], entry[4], pools)))
                elif entry[0] == "S":
                    reads.append("S%d/%d=%s" % (index_of(pools["addresses"], entry[1]), index_of(pools["keys"], entry[2]),
                                                read_text(entry[3], entry[4], pools)))
            for entry in env.log[start:]:
                if entry[0] in ("A", "S"):
                    require(entry[1] == address and entry[2] in (None, key), "read arguments")
                elif entry[0] == "insert":
                    require(entry[1] == key, "slot insert key")
            calls.append("call %d %d %s %s" % (index_of(pools["addresses"], address), index_of(pools["keys"], key),
                                               "fault" if fault else word_text(pools, value), ",".join(reads) or "-"))
            if fault:
                break
            path = "".join(e[0][0] for e in env.log[start:] if e[0] in ("A", "S"))
            stats[path] = stats.get(path, 0) + 1
        if fault:
            # the thread dies natively: no later call and no final cache
            stats["fault"] = stats.get("fault", 0) + 1
            lines += ["case %d" % case] + ["init " + account_text(x) for x in before] + calls + ["end"]
            env.finish()
            continue
        drop_text(env)
        after = decode_cache(env, pools, db)
        require(env.memory.bytes_at(db, 0x18) == before_db[:0x18] and env.memory.bytes_at(db + 0x40, 0x60) == before_db[0x40:],
                "database bytes outside the account map unchanged")
        created = sum(1 for acct in after if acct[4])
        require(env.memory.read(env.arc, 8) == ARC_COUNT + created, "default-code Arc count")
        lines.append("case %d" % case)
        lines += ["init " + account_text(x) for x in before]
        lines += calls
        lines += ["final " + account_text(x) for x in after]
        lines.append("end")
        env.finish()
    return lines, stats


# ----------------------------------------------------------------------------
# undo arms of 0x5be3400


def put_evm_account(env, table, address, status, slots, shape):
    raw = bytearray(b"\x5a" * 0xA8)
    raw[0:20] = address
    raw[0x18 + 0x20:0x18 + 0x28] = S_STORAGE.to_bytes(8, "little")
    raw[0x18 + 0x8C] = status
    at = table.insert(bytes(raw))
    storage = Table(env.memory, at + 0x18, 0x68, 32, hash_word, S_STORAGE)
    if not slots and shape == "singleton":
        storage.empty_singleton()
        return
    storage.allocate(env.arena, 32 if shape == "dense" else buckets_for(len(slots) + (0 if shape == "full" else 2)))
    for key, (original, present, txid, cold) in slots:
        storage.insert(key + word_bytes(original) + word_bytes(present) + txid.to_bytes(4, "little") + bytes([cold]) + b"\x5a" * 3)
    if shape == "tombstone":
        storage.tombstone(random.Random(len(slots)))


def decode_evm(env, pools, header):
    table = Table(env.memory, header, 0xA8, 20, hash_address, S_ACCOUNTS)
    accounts, fields = [], set()
    for at, raw in table.entries():
        status_at = at + 0x18 + 0x8C
        storage = Table(env.memory, at + 0x18, 0x68, 32, hash_word, S_STORAGE)
        slots = []
        for slot_at, r in storage.entries():
            slots.append((index_of(pools["keys"], r[:32]), word_text(pools, int.from_bytes(r[32:64], "little")),
                          word_text(pools, int.from_bytes(r[64:96], "little")), struct.unpack_from("<I", r, 96)[0], r[100]))
            # every field the vector records: original, present, transaction id, cold byte
            fields.update(range(slot_at + 0x20, slot_at + 0x65))
        accounts.append((index_of(pools["addresses"], raw[:20]), env.memory.read(status_at, 1), sorted(slots)))
        fields.add(status_at)
    return sorted(accounts), fields


def evm_text(a):
    slots = ",".join("%d=%s/%s/%d/%d" % s for s in a[2]) or "-"
    return "%d %d %s" % (a[0], a[1], slots)


def run_undo(env, pools, count, dense=False, first=0, outcomes=None):
    rng = random.Random(0x5BE3400 + dense)
    lines = []
    keys = pools["keys"][:9]
    addresses = pools["addresses"][:BASE_ADDRESSES]
    if dense:
        keys = keys + pools["keys"][BASE_KEYS:]
        addresses = addresses + pools["addresses"][BASE_ADDRESSES:]
    outcomes = {} if outcomes is None else outcomes
    for case in range(first, first + count):
        env.reset()
        a = env.arena
        header = a.alloc(0x28)
        env.memory.write(header + 0x20, 8, S_ACCOUNTS)
        table = Table(env.memory, header, 0xA8, 20, hash_address, S_ACCOUNTS)
        target = target_key = None
        if dense:
            include = rng.random() < 0.75
            n = 28 - rng.choice((0, 1, 2))
            target, chosen = adversarial(rng, addresses, n, include, hash_address, S_ACCOUNTS)
            target_key = rng.choice(keys)
        else:
            n = rng.choice((0, 1, 1, 2, 3, 5))
            chosen = rng.sample(addresses, n)
        if n == 0 and rng.random() < 0.5:
            table.empty_singleton()
        else:
            table.allocate(a, 32 if dense else buckets_for(n + rng.choice((0, 1, 3))))
        slot_keys = {}
        for address in chosen:
            big = dense and (address == target or rng.random() < 0.1)
            count_slots = 28 - rng.choice((0, 1, 2)) if big else rng.choice((0, 1, 2, 4))
            if address == target:
                target_key, members = adversarial(rng, keys, count_slots, rng.random() < 0.75, hash_word, S_STORAGE)
            else:
                members = rng.sample(keys, count_slots)
            slots = [(k, (rng.choice(pools["words"]), rng.choice(pools["words"]), rng.choice((0, 1, 7, M64 & 0xFFFFFFFF)),
                          rng.choice((0, 0, 1, 2)))) for k in members]
            slot_keys[address] = [k for k, _ in slots]
            put_evm_account(env, table, address, rng.getrandbits(8), slots,
                            "dense" if big else rng.choice(("singleton", "roomy", "full", "tombstone")))
        if not dense and rng.random() < 0.2:
            table.tombstone(rng)
        tag = rng.choice((2, 8, 9))
        if chosen and rng.random() < 0.75:
            address = rng.choice(chosen)
        else:
            address = rng.choice(addresses)
        key = rng.choice(keys)
        resident = slot_keys.get(address, [])
        if tag != 2 and resident and rng.random() < 0.7:
            key = rng.choice(resident)
        if target:
            address, key = target, target_key
        had = rng.choice(pools["words"])
        flag = rng.choice((0, 1, 1, 0x80))
        entry = a.alloc(0x58)
        raw = bytearray(rng.getrandbits(8) for _ in range(0x58))
        raw[0] = tag
        raw[1:21] = address
        raw[0x18:0x38] = key
        raw[0x38:0x58] = word_bytes(had)
        env.memory.put_bytes(entry, bytes(raw))
        before, fields = decode_evm(env, pools, header)
        snapshot = env.memory.bytes_at(X.HEAP_BASE, a.top - X.HEAP_BASE)
        try:
            rax = env.m.run(0x5BE3400, {X.RDI: entry, X.RSI: header, X.RDX: 0x7E0000F00, X.RCX: flag})
            del rax
            outcome = "ok"
        except X.Panicked as p:
            outcome = "panic:%d:%d" % p.args[0]
        after_bytes = env.memory.bytes_at(X.HEAP_BASE, a.top - X.HEAP_BASE)
        changed = {X.HEAP_BASE + i for i in range(len(snapshot)) if snapshot[i] != after_bytes[i]}
        require(changed <= fields, "undo wrote outside the recorded status and slot fields")
        after, _ = decode_evm(env, pools, header)
        if outcome != "ok":
            require(after == before, "panicking undo leaves the state unchanged")
        outcomes[(tag, outcome)] = outcomes.get((tag, outcome), 0) + 1
        lines.append("case %d %d %d %d %d %d" % (case, flag, tag, index_of(pools["addresses"], address), index_of(pools["keys"], key),
                                                 word_index(pools, had)))
        lines += ["init " + evm_text(x) for x in before]
        lines.append("outcome " + outcome)
        lines += ["final " + evm_text(x) for x in after]
        lines.append("end")
        env.finish()
    return lines, outcomes


# ----------------------------------------------------------------------------
# SLOAD handlers (opcode slot 0x54)

# handler, FDE end, loader, loader GOT slot, opcode table
SLOAD = {"A": (0x2993FF0, 0x2994402, 0x4E33680, 0x64E6D90, 0x6441210),
         "B": (0x2993BD0, 0x2993FE2, 0x433BCF0, 0x64E6D98, 0x6441F00)}
# RIP-relative sites of the twins: offset, length, displacement offset, A target, B target
SLOAD_RIP = ((0x093, 7, 3, 0x64DFA78, 0x64DFA78), (0x1C0, 7, 3, 0x64DFA78, 0x64DFA78),
             (0x30E, 6, 2, 0x64E6D90, 0x64E6D98), (0x374, 6, 2, 0x64E6D90, 0x64E6D98))
CLOBBER = 0xC1C1C1C1C1C1C1C1
ROW_ADDRESS = b"\x5a" * 20                                              # tests/journaled.rs ADDRESS
ROW_KEY = word_bytes(0x1111 | 0x2222 << 64 | 0x3333 << 128 | 0x4444 << 192)  # tests/journaled.rs KEY


def sload_facts(image):
    """FDE extents, opcode-table slots, loader slots and twin equality of the SLOAD handlers."""
    rel = image.relative()
    blobs = {}
    for which, (start, end, loader, slot, table) in SLOAD.items():
        require(image.exact_fde(start) == (start, end), "SLOAD %s FDE %#x..%#x" % (which, start, end))
        require(rel.get(table + 0x54 * 8) == start, "table %#x opcode 0x54 -> %#x" % (table, start))
        require(rel.get(slot) == loader, "loader slot %#x -> %#x" % (slot, loader))
        blobs[which] = image.blob[image.offset(start):image.offset(end)]
    require(len(blobs["A"]) == len(blobs["B"]) == 0x412, "twins of 1,042 bytes")
    allowed = set()
    for at, size, disp, target_a, target_b in SLOAD_RIP:
        for which, target in (("A", target_a), ("B", target_b)):
            d = struct.unpack_from("<i", blobs[which], at + disp)[0]
            require(SLOAD[which][0] + at + size + d == target, "RIP target %s+%#x" % (which, at))
        allowed.update(range(at + disp, at + disp + 4))
    diff = {i for i in range(0x412) if blobs["A"][i] != blobs["B"][i]}
    require(diff and diff <= allowed, "twins differ only in the four RIP displacements")
    return len(diff)


def put_frame(env, a, address, spec, gas, stack_words):
    """Interpreter fields read by the handler: stack +0x28/+0x30, address +0x78, gas +0x188, spec +0x1a9."""
    frame = a.alloc(0x1B0)
    stack = a.alloc(32 * len(stack_words) + 32)
    for j, raw in enumerate(stack_words):
        env.memory.put_bytes(stack + 32 * j, raw)
    env.memory.write(frame + 0x28, 8, stack)
    env.memory.write(frame + 0x30, 8, len(stack_words))
    env.memory.put_bytes(frame + 0x78, address)
    env.memory.write(frame + 0x188, 8, gas)
    env.memory.write(frame + 0x1A9, 1, spec)
    return frame, stack


def put_host(env, a, gate, txid, members, shape, rng):
    """Host fields: parameters +0x250 (cold price +0xc8), account map +0x338 (seed +0x358), txid +0x390."""
    host, params = a.alloc(0x3A0), a.alloc(0x160)
    env.memory.write(host + 0x250, 8, params)
    env.memory.write(params + 0xC8, 8, gate)
    env.memory.write(host + 0x390, 4, txid)
    env.memory.write(host + 0x358, 8, S_ACCOUNTS)
    table = Table(env.memory, host + 0x338, 0xA8, 20, hash_address, S_ACCOUNTS)
    if not members and shape == "singleton":
        table.empty_singleton()
    else:
        table.allocate(a, 32 if shape == "dense" else buckets_for(len(members) + (0 if shape == "tight" else 2)))
    for member in members:
        put_evm_account(env, table, member, rng.getrandbits(8), [], "singleton")
    if shape == "tombstone":
        table.tombstone(rng)
    accounts = {raw[:20]: at + 0x18 for at, raw in table.entries()}
    return host, accounts


def run_handler(env, which, frame, stack, depth, host, account, txid, address, key, slot, script):
    """Run one handler; returns (status, gas after, top after, loader call or None)."""
    start, _, loader, _, _ = SLOAD[which]
    env.expect = {"loader": loader, "block": (account, host + 0x288, host + 0x2E0, host + 0x398, txid, address),
                  "key": key, "slot": slot, "script": script}
    a = env.arena
    snapshot = env.memory.bytes_at(X.HEAP_BASE, a.top - X.HEAP_BASE)
    start_log = len(env.log)
    status = env.m.run(start, {X.RDI: frame, X.RSI: host}) & 0xFF
    after = env.memory.bytes_at(X.HEAP_BASE, a.top - X.HEAP_BASE)
    top_at = stack + 32 * (depth - 1)
    allowed = [(frame + 0x188, 8)] + ([(top_at, 32)] if depth else [])

    def masked(raw):
        out = bytearray(raw)
        for at, size in allowed:
            out[at - X.HEAP_BASE:at - X.HEAP_BASE + size] = bytes(size)
        return out
    require(masked(snapshot) == masked(after), "handler wrote outside the gas word and the stack top")
    calls = [e for e in env.log[start_log:] if e[0] == "L"]
    require(len(calls) <= 1 and (env.expect is None) == bool(calls), "at most one loader call")
    env.expect = None
    top = env.memory.bytes_at(top_at, 32) if depth else None
    return status, env.memory.read(frame + 0x188, 8), top, calls[0] if calls else None


def run_sload(env, pools, count):
    rng = random.Random(0x2993FF0)
    lines, stats = [], {}
    keys = pools["keys"][:BASE_KEYS]
    base = pools["addresses"][:BASE_ADDRESSES]
    every = base + pools["addresses"][BASE_ADDRESSES:]
    for case in range(count):
        env.reset()
        a = env.arena
        which = "AB"[case % 2]
        shape = "dense" if rng.random() < 0.04 else rng.choice(("singleton", "roomy", "roomy", "tight", "tombstone"))
        if shape == "dense":
            address, members = adversarial(rng, every, 28 - rng.choice((0, 1, 2)), rng.random() < 0.7,
                                           hash_address, S_ACCOUNTS)
        else:
            members = rng.sample(base, rng.choice((0, 1, 1, 2, 3, 5)))
            address = rng.choice(members) if members and rng.random() < 0.75 else rng.choice(base)
        gate = rng.choice((0, 1, 100, 2000, 2100, M64, rng.getrandbits(64), rng.getrandbits(12)))
        gas = rng.choice((gate, gate, (gate - 1) & M64, (gate + 1) & M64, 0, M64, rng.getrandbits(64),
                          rng.getrandbits(16)))
        spec = rng.choice((0, 1, 5, 6, 6, 7, 7, 8, 11, 0x80, 0xFF))
        depth = rng.choice((0, 1, 1, 1, 2, 3, 17))
        key = rng.choice(keys)
        stack_words = [word_bytes(rng.choice(pools["words"])) for _ in range(max(depth - 1, 0))] + ([key] if depth else [])
        txid = rng.choice((0, 1, 0x80000000, 0xFFFFFFFF, rng.getrandbits(32)))
        frame, stack = put_frame(env, a, address, spec, gas, stack_words)
        host, accounts = put_host(env, a, gate, txid, members, shape, rng)
        value, original = rng.choice(pools["words"]), rng.choice(pools["words"])
        slot = a.alloc(0x48)
        env.memory.put_bytes(slot, word_bytes(original) + word_bytes(value) + b"\xa5" * 8)
        consistent = rng.random() < 0.85
        picks = rng.choice((0, 2)), rng.choice((0, 1)), rng.choice((0, 1, 2))

        def script(skip, picks=picks, consistent=consistent):
            return (picks[0] if skip else picks[1]) if consistent else picks[2]

        status, gas_after, top, call = run_handler(env, which, frame, stack, depth, host, accounts.get(address),
                                                   txid, address, key, slot, script)
        call_text = "-" if call is None else "%d:%d:%d" % (call[1], call[2], word_index(pools, value))
        if top is None:
            top_text = "-"
        elif top == key:
            top_text = "k%d" % index_of(pools["keys"], top)
        elif int.from_bytes(top, "little") in pools["words"]:
            top_text = "w%d" % word_index(pools, int.from_bytes(top, "little"))
        else:
            top_text = "x%064x" % int.from_bytes(top, "little")
        member_text = ",".join(str(index_of(pools["addresses"], x)) for x in members) or "-"
        lines.append("%d %s %d %d %d %d %d %s %d %s %s | %02x %d %s" % (
            case, which, spec, gas, gate, txid, index_of(pools["addresses"], address), member_text, depth,
            "%d" % index_of(pools["keys"], key) if depth else "-", call_text, status, gas_after, top_text))
        label = "%s %02x %s" % ("spec>6" if spec > 6 else "spec<=6", status,
                                "-" if call is None else "skip%d dl%d" % (call[1], call[2]))
        stats[label] = stats.get(label, 0) + 1
        env.finish()
    return lines, stats


def family_a_loads():
    """Family-A load rows retained in RE-011-storage-warm-cold-115, as projected in
    tests/journaled-family-a.txt: (case, txid, skip, dl, present after the load)."""
    rows = []
    for line in (TESTS / "journaled-family-a.txt").read_text().splitlines():
        if not line.startswith("L "):
            continue
        x, e, words = line.split(" | ")
        x, e = x.split(), e.split()
        table = [int(w, 16) for w in words.split(",")] if words else []
        present = None if e[1] == "-" else table[int(e[1].split(":")[1])]
        rows.append((int(x[1]), int(x[2]), x[3] == "1", int(e[0]), present))
    require(len(rows) == 1700, "1,700 family-A load rows")
    return rows


def run_sload_rows(env, pools, count):
    """Handler A over the retained family-A load rows (all 1,700 by default):
    the loader stub returns the row's byte and slot. Spec, gas and price are
    chosen so that the rule the crate models gives the row's skip flag; the
    flag the handler passed is recorded, and the crate compares it with the
    row's."""
    rng = random.Random(0x4E33680)
    lines, stats = [], {}
    for case, txid, skip, dl, present in family_a_loads()[:count]:
        require(dl in (0, 1) or (dl == 2 and skip), "row loader byte consistent with its skip flag")
        env.reset()
        a = env.arena
        if skip or rng.random() < 0.5:
            spec = rng.choice((7, 8, 11, 0xFF))
            gate = rng.choice((1, 100, 2000, 2100, M64))
            gas = rng.randrange(gate) if skip else min(gate + rng.choice((0, 1, rng.getrandbits(20))), M64)
        else:
            spec = rng.choice((0, 1, 5, 6))
            gate = rng.choice((0, 100, 2100, M64))
            gas = rng.choice((0, gate, rng.getrandbits(64)))
        depth = rng.choice((1, 1, 2, 5))
        stack_words = [word_bytes(rng.choice(pools["words"])) for _ in range(depth - 1)] + [ROW_KEY]
        frame, stack = put_frame(env, a, ROW_ADDRESS, spec, gas, stack_words)
        members = [ROW_ADDRESS] + rng.sample(pools["addresses"][:BASE_ADDRESSES], rng.choice((0, 1, 3)))
        host, accounts = put_host(env, a, gate, txid, members, rng.choice(("roomy", "tight", "tombstone")), rng)
        slot = a.alloc(0x48)
        original = rng.choice(pools["words"])
        env.memory.put_bytes(slot, word_bytes(original) + word_bytes(present or 0) + b"\xa5" * 8)

        def script(flag, dl=dl):
            return dl

        status, gas_after, top, call = run_handler(env, "A", frame, stack, depth, host, accounts[ROW_ADDRESS],
                                                   txid, ROW_ADDRESS, ROW_KEY, slot, script)
        require(call is not None, "row account present: loader called")
        lines.append("%d %d %d %d %d | %02x %d %064x %d" % (case, spec, gas, gate, depth, status, gas_after,
                                                           int.from_bytes(top, "little"), call[1]))
        label = "%02x dl%d" % (status, dl)
        stats[label] = stats.get(label, 0) + 1
        env.finish()
    return lines, stats


# ----------------------------------------------------------------------------


def header(pools, title):
    out = ["# %s" % title,
           "# generated by research/work-items/RE-011-node115-sstore-journaled-db/emulate.py from node #115",
           "# %s; executed #115 code, stubbed callees" % X.SHA256]
    out += ["address %d %s" % (i, a.hex()) for i, a in enumerate(pools["addresses"])]
    out += ["key %d %064x" % (i, int.from_bytes(k, "little")) for i, k in enumerate(pools["keys"])]
    out += ["word %d %064x" % (i, w) for i, w in enumerate(pools["words"])]
    out += ["hash %d %s" % (i, (h or KECCAK).hex()) for i, h in enumerate(pools["hashes"])]
    out += ["nonce %d %d" % (i, n) for i, n in enumerate(pools["nonces"])]
    return out


COUNTS = {"cache": 1500, "undo": 1500, "dense": 80, "sload": 3000, "rows": 1700}
FILES = ("emulated-reads.txt", "emulated-cache.txt", "emulated-undo.txt", "emulated-sload.txt", "emulated-sload-rows.txt")


def build(patches=None, counts=COUNTS, image=None):
    global KECCAK
    env = Env(image or X.load_image(), patches)
    KECCAK = env.keccak_empty
    p = pools()
    reads = run_reads(env, p)
    cache, cache_stats = run_cache(env, p, counts["cache"])
    more, _ = run_cache(env, p, counts["dense"], True, counts["cache"], cache_stats)
    cache += more
    undo, undo_stats = run_undo(env, p, counts["undo"])
    more, _ = run_undo(env, p, counts["dense"], True, counts["undo"], undo_stats)
    undo += more
    twin_bytes = sload_facts(env.image)
    sload, sload_stats = run_sload(env, p, counts["sload"])
    rows, row_stats = run_sload_rows(env, p, counts["rows"])
    files = {
        "emulated-reads.txt": header(p, "0x43c89a0 / 0x43c8f80 folding reads: fn address key account storage | result reads drops") + reads,
        "emulated-cache.txt": header(p, "0x5441fe0 cache database: init/call/final records per case") + cache,
        "emulated-undo.txt": header(p, "0x5be3400 undo arms 2/8/9: case n flag tag address key had | init | outcome | final") + undo,
        "emulated-sload.txt": header(p, "SLOAD 0x2993ff0 (A) / 0x2993bd0 (B): case table spec gas gate txid address "
                                        "accounts depth key skip:dl:value | status gas top") + sload,
        "emulated-sload-rows.txt": ["# SLOAD 0x2993ff0 over the 1,700 family-A load rows of tests/journaled-family-a.txt",
                                    "# generated by research/work-items/RE-011-node115-sstore-journaled-db/emulate.py from node #115",
                                    "# %s; executed #115 code, loader stubbed with each row's result" % X.SHA256,
                                    "# case spec gas gate depth | status gas top skip-flag"] + rows,
    }
    require(tuple(files) == FILES, "vector file set")
    texts = {name: "\n".join(lines) + "\n" for name, lines in files.items()}
    return texts, {"cache_paths": cache_stats, "undo_outcomes": {"%d %s" % k: v for k, v in sorted(undo_stats.items())},
                   "sload_outcomes": dict(sorted(sload_stats.items())), "sload_row_outcomes": dict(sorted(row_stats.items())),
                   "sload_twin_differing_bytes": twin_bytes,
                   "steps": env.m.steps, "executed": len(env.m.seen), "coverage": coverage(env)}


def coverage(env):
    """Executed / decoded instructions per real function (Capstone boundaries from the FDE start)."""
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for va in sorted(REAL):
        start, end = env.image.exact_fde(va)
        code = env.image.blob[env.image.offset(start):env.image.offset(end)]
        rows = [r.address for r in decoder.disasm(code, start)]
        out["%#x" % va] = "%d/%d" % (len(env.m.seen.intersection(rows)), len(rows))
    return out


# Code-byte controls: each patch must change at least one emulated vector.
CONTROLS = [
    ("cache state bit 0 -> bit 1 test (0x5442136)", 0x5442136, "a801", "a802"),
    ("found account state 3 -> 1 (0x5be5b3c)", 0x5BE5B42, "03", "01"),
    ("not-existing state 0 -> 2 (0x5be5d0b)", 0x5BE5D11, "00", "02"),
    ("occupied slot treated as vacant (0x5442102 je -> nop)", 0x5442102, "0f842d010000", "660f1f440000"),
    ("storage tag odd test -> bit 1 (0x43c8ab3)", 0x43C8AB3, "a801", "a802"),
    ("basic read Some tag 1 -> 0 (0x43c902d)", 0x43C902D, "83f801", "83f800"),
    ("account absent read as found (0x43c8a20 je -> jne)", 0x43C8A20, "0f84", "0f85"),
    ("touch undo clears 0x08 (0x5be35d0)", 0x5BE35D6, "fb", "f7"),
    ("precompile exemption compares 0x..02 (0x5be35a7)", 0x5BE35A7, "483500000003", "483500000002"),
    ("tag 9 undo leaves the slot warm (0x5be3585)", 0x5BE3588, "01", "00"),
    ("tag 8 undo writes the original (0x5be3972)", 0x5BE3972, "f30f7f4830", "f30f7f4810"),
    ("SLOAD A modern from spec 6 (0x2994025)", 0x2994025, "80bfa901000006", "80bfa901000005"),
    ("SLOAD A skip when gas <= price (0x29942ac setb -> setbe)", 0x29942AC, "0f92c2", "0f96c2"),
    ("SLOAD A cold test bit 1 (0x2994389)", 0x2994389, "f6c201", "f6c202"),
    ("SLOAD A old failure status 0x37 (0x299436f)", 0x299436F, "b036", "b037"),
    ("SLOAD A pushes original high half (0x29943b7)", 0x29943B7, "0f104030", "0f104010"),
    ("SLOAD B empty-stack status 0x2d (0x2993fdf)", 0x2993FDF, "b02c", "b02d"),
    ("SLOAD B skip flag never set (0x2993e8c setb -> seto)", 0x2993E8C, "0f92c2", "0f90c2"),
]


CONTROL_COUNTS = {"cache": 300, "undo": 300, "dense": 10, "sload": 600, "rows": 300}


def patched(image, label, va, old, new):
    old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
    require(image.blob[image.offset(va):image.offset(va) + len(old_b)] == old_b, "control anchor " + label)
    require(len(old_b) == len(new_b) and old_b != new_b, "control changes bytes in place " + label)
    return {va + i: b for i, b in enumerate(new_b)}


def build_control(image, control, counts=COUNTS):
    """Vectors of the patched code, or the generator check that rejected it."""
    try:
        return build(patched(image, *control), counts, image)[0], None
    except (Fail, X.Halt, X.EvidenceError, X.Panicked) as error:
        return None, "%s: %s" % (type(error).__name__, error)


def run_controls(counts):
    """Every patch must be recorded by the generator (not rejected by one of
    its checks) and must change at least one vector file."""
    image = X.load_image()
    base = build(None, counts, image)[0]
    results = []
    for control in CONTROLS:
        texts, error = build_control(image, control, counts)
        require(error is None, "code-byte control rejected by the generator: %s (%s)" % (control[0], error))
        changed = sorted(name for name in texts if texts[name] != base[name])
        require(changed, "code-byte control survived: " + control[0])
        results.append((control[0], changed))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and run the controls")
    args = parser.parse_args()
    texts, stats = build()
    if args.check:
        for name, text in texts.items():
            require((TESTS / name).read_text() == text, name + " equals the regenerated emulation")
        for label, changed in run_controls(CONTROL_COUNTS):
            print("control rejected:", label, "->", ", ".join(changed))
        stats["controls_rejected"] = len(CONTROLS)
    else:
        for name, text in texts.items():
            (TESTS / name).write_text(text)
    for name, text in texts.items():
        stats[name] = {"lines": text.count("\n"), "sha256": hashlib.sha256(text.encode()).hexdigest()}
    for key in sorted(stats):
        print(key, stats[key])


if __name__ == "__main__":
    try:
        main()
    except Fail as error:
        print("emulate: " + str(error), file=sys.stderr)
        sys.exit(1)
