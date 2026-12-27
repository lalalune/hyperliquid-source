#!/usr/bin/env python3
"""RE-001 #3925: interpret node #115 sub-account FDEs for the Rust `vaults` crate (behavior vectors).

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated .eh_frame FDEs read from
artifacts/node/115/hl-node; the Rust integration tests in src/vaults/tests replay the committed rows.

Sections (each: authenticated FDE, interpreted rows, byte-patch mutation controls):
  is_sub_account        0x366b040..0x366b0c6  -> src/vaults/tests/sub_account_is_sub_account_115.tsv
  master_lookup         0x366af60..0x366b035  -> src/vaults/tests/sub_account_master_lookup_115.tsv
  new_sub_account_user  0x366aca0..0x366af57  -> src/vaults/tests/sub_account_derive_address_115.tsv

    python3 research/work-items/RE-001-node115-vaults-behavior-subaccount/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-vaults-behavior-subaccount/verify.py --write   # regenerate rows
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

TESTS = ROOT / "src/vaults/tests"
RESULT = PACKET / "verification.json"
M64 = (1 << 64) - 1

# Shared IndexMap / SubAccountTracker helper addresses verified in
# RE-001-i3925-sub-account-lookup-relocations and RE-007-node115-vaults-identity-batch-1.
HASH_USER = 0x4717440
INDEXMAP_FIND = 0x3ED25B0
MASTER_MAP_GET = 0x4716880
PANIC_BOUNDS_SLOT = 0x64DF620
PANIC_BOUNDS_HOOK = 0xDEAD1001
MAP_RS_LOC = 0x6493B30

# Layout offsets of SubAccountTracker::sub_account_to_master (IndexMap<Address, Address>)
TRACKER_BASE = x.HEAP_BASE
SRET_PTR = x.HEAP_BASE + 0xC0
USER_PTR = x.HEAP_BASE + 0x100
ENTRIES_PTR = x.HEAP_BASE + 0x200
ARENA_USED = 0x4000
SEED0 = 0x115_0001_2345_6789
SEED1 = 0x115_9876_5432_10FE


def lcg(seed):
    state = seed
    while True:
        state = (state * 6364136223846793005 + 1442695040888963407) & M64
        yield state


def det_hash(seed0, seed1, key_bytes):
    """Non-symmetric deterministic hash model for 0x4717440 hook (depends on both seed0 and seed1)."""
    h = (seed0 * 0x9E3779B97F4A7C15 + seed1 * 0xBF58476D1CE4E5B9 + 0x115) & M64
    for b in key_bytes:
        h = ((h ^ b) * 0x100000001B3) & M64
    return h ^ (h >> 33)


def addr_from_rng(rng):
    chunks = [next(rng) for _ in range(3)]
    return b"".join(c.to_bytes(8, "little") for c in chunks)[:20]


def addr_pattern(tag):
    return bytes((tag + i * 7) & 0xFF for i in range(20))


def flip_byte(addr, idx, mask=0x01):
    buf = bytearray(addr)
    buf[idx] ^= mask
    return bytes(buf)


def fmt_entries(entries):
    if not entries:
        return "-"
    return ",".join(f"{k.hex()}:{v.hex()}" for k, v in entries)


class AllBut:
    """Membership predicate allowing Machine.real to execute all native #115 callees except hooked ones."""

    def __init__(self, excluded):
        self.excluded = excluded

    def __contains__(self, addr):
        return addr not in self.excluded


class SubAccountLookupRig(x.Machine):
    """Interprets SubAccountTracker lookup FDEs with IndexMap hooks at 0x4717440 and 0x3ed25b0."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.force_oob_idx = False
        self.last_panic = None
        self.memory.statics[PANIC_BOUNDS_SLOT] = PANIC_BOUNDS_HOOK
        self.calls = {
            HASH_USER: self._hash_user,
            INDEXMAP_FIND: self._indexmap_find,
        }
        self.slots = {
            PANIC_BOUNDS_HOOK: self._panic_bounds,
        }

    def _panic_bounds(self, m):
        self.last_panic = (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX])
        raise x.Panicked("panic_bounds_check")

    def _hash_user(self, m):
        seed0 = m.regs[x.RDI] & M64
        seed1 = m.regs[x.RSI] & M64
        user_ptr = m.regs[x.RDX]
        key = m.memory.bytes_at(user_ptr, 20)
        m.regs[x.RAX] = det_hash(seed0, seed1, key)

    def _indexmap_find(self, m):
        core = m.regs[x.RDI]
        wanted_hash = m.regs[x.RSI] & M64
        user_ptr = m.regs[x.RDX]
        if core < x.HEAP_BASE or core + 0x18 > x.HEAP_BASE + ARENA_USED:
            raise x.Halt("bad core ptr: %#x" % core)
        entries_ptr = m.memory.read(core + 0x08, 8)
        count = m.memory.read(core + 0x10, 8)
        if count > 64 or entries_ptr < x.HEAP_BASE or entries_ptr + 48 * count > x.HEAP_BASE + ARENA_USED:
            raise x.Halt("bad entries table: ptr=%#x len=%#x" % (entries_ptr, count))
        if self.force_oob_idx:
            m.regs[x.RAX] = 1
            m.regs[x.RDX] = count
            m.keep_rdx = True
            return
        key = m.memory.bytes_at(user_ptr, 20)
        for idx in range(count):
            base = entries_ptr + 48 * idx
            entry_hash = m.memory.read(base, 8)
            entry_key = m.memory.bytes_at(base + 8, 20)
            if entry_hash == wanted_hash and entry_key == key:
                m.regs[x.RAX] = 1
                m.regs[x.RDX] = idx
                m.keep_rdx = True
                return
        m.regs[x.RAX] = 0
        m.regs[x.RDX] = 0
        m.keep_rdx = True

    def load_tracker(self, entries, user, seed0=SEED0, seed1=SEED1, corrupt_single_hash=False):
        mem = self.memory
        mem.reset(ARENA_USED)
        mem.write(TRACKER_BASE + 0x50, 8, ENTRIES_PTR if entries else 0)
        mem.write(TRACKER_BASE + 0x58, 8, len(entries))
        mem.write(TRACKER_BASE + 0x80, 8, seed0)
        mem.write(TRACKER_BASE + 0x88, 8, seed1)
        for idx, (sub_addr, master_addr) in enumerate(entries):
            base = ENTRIES_PTR + 48 * idx
            h = 0xDEAD_BEEF_CAFE_BABE if (corrupt_single_hash and len(entries) == 1) else det_hash(seed0, seed1, sub_addr)
            mem.write(base, 8, h)
            mem.put_bytes(base + 8, sub_addr)
            mem.put_bytes(base + 0x1C, master_addr)
        mem.put_bytes(USER_PTR, user)
        mem.put_bytes(SRET_PTR, bytes([0xAA] * 21))


# --------------------------------------------------------------------------- is_sub_account
IS_SUB_ACCOUNT, IS_SUB_ACCOUNT_END = 0x366B040, 0x366B0C6
IS_SUB_ACCOUNT_HEADER = "entries\tuser\tis_sub_account"


def is_sub_account_cases():
    for user in (
        bytes(20),
        bytes([0xFF] * 20),
        addr_pattern(1),
        addr_pattern(0x5A),
        bytes(range(20)),
        bytes(range(20, 40)),
    ):
        yield [], user, False

    for idx, (sub, master) in enumerate((
        (bytes(20), addr_pattern(0xA0)),
        (bytes([0xFF] * 20), addr_pattern(0xB0)),
        (bytes(range(20)), bytes(range(100, 120))),
        (addr_pattern(0x33), addr_pattern(0x77)),
    )):
        yield [(sub, master)], sub, (idx % 2 == 1)
        yield [(sub, master)], master, False

    anchor_sub = bytes(range(1, 21))
    anchor_master = bytes(range(0x80, 0x80 + 20))
    yield [(anchor_sub, anchor_master)], anchor_sub, True
    for pos in range(20):
        yield [(anchor_sub, anchor_master)], flip_byte(anchor_sub, pos, 0x01), False
        yield [(anchor_sub, anchor_master)], flip_byte(anchor_sub, pos, 0x80), False

    for size in (2, 3, 5, 8, 12):
        entries = [(addr_pattern(10 * size + i), addr_pattern(200 + i)) for i in range(size)]
        for pick in sorted({0, size // 2, size - 1}):
            yield entries, entries[pick][0], False
        yield entries, addr_pattern(0xFE), False
        yield entries, entries[0][1], False
        for pos in (0, 7, 15, 16, 19):
            yield entries, flip_byte(entries[-1][0], pos, 0x01), False

    rng = lcg(0x115_B040)
    for step in range(96):
        n = step % 11
        seen_keys = set()
        entries = []
        while len(entries) < n:
            k = addr_from_rng(rng)
            if k not in seen_keys:
                seen_keys.add(k)
                entries.append((k, addr_from_rng(rng)))
        if n > 0 and step % 2 == 0:
            user = entries[step % n][0]
        elif n > 0 and step % 5 == 0:
            user = flip_byte(entries[0][0], step % 20, 0x04)
        else:
            user = addr_from_rng(rng)
        yield entries, user, False


def is_sub_account_rows(image, patches=None, sink=None):
    rig = SubAccountLookupRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for entries, user, corrupt_single_hash in is_sub_account_cases():
        rig.load_tracker(entries, user, corrupt_single_hash=corrupt_single_hash)
        got = rig.run(IS_SUB_ACCOUNT, {x.RDI: TRACKER_BASE, x.RSI: USER_PTR}) & 0xFF
        if got > 1:
            raise x.EvidenceError("non-bool tag %#x" % got)
        yield f"{fmt_entries(entries)}\t{user.hex()}\t{got}"


IS_SUB_ACCOUNT_CONTROLS = (  # (address, original, replacement)
    (0x366B043, 0x58, 0x50),  # entries.len offset +0x58 -> +0x50
    (0x366B047, 0x74, 0x75),  # len == 0 je -> jne
    (0x366B04C, 0x01, 0x02),  # cmp rax, 1 -> cmp rax, 2
    (0x366B05B, 0x08, 0x09),  # len==1 entry0 key[0..16] offset +8 -> +9
    (0x366B064, 0x10, 0x11),  # len==1 user[16..20] offset +0x10 -> +0x11
    (0x366B069, 0x18, 0x19),  # len==1 entry0 key[16..20] offset +0x18 -> +0x19
    (0x366B077, 0xFF, 0xFE),  # len==1 cmp eax, 0xffff -> 0xfffe
    (0x366B07C, 0x94, 0x95),  # len==1 sete al -> setne al
    (0x366B089, 0x48, 0x40),  # len>=2 lea rbx, [rdi + 0x48] -> [rdi + 0x40]
    (0x366B08D, 0x80, 0x88),  # len>=2 seed0 offset +0x80 -> +0x88
    (0x366B094, 0x88, 0x80),  # len>=2 seed1 offset +0x88 -> +0x80
    (0x366B0BA, 0x01, 0x00),  # len>=2 cmp rax, 1 -> cmp rax, 0
    (0x366B0BC, 0x94, 0x95),  # len>=2 sete al -> setne al
)


# --------------------------------------------------------------------------- master_lookup
MASTER_LOOKUP, MASTER_LOOKUP_END = 0x366AF60, 0x366B035
MASTER_LOOKUP_HEADER = "entries\tuser\tfound\tmaster"


def master_lookup_cases():
    for user in (
        bytes(20),
        bytes([0xFF] * 20),
        addr_pattern(1),
        addr_pattern(0x5A),
        bytes(range(20)),
        bytes(range(20, 40)),
    ):
        yield [], user, False

    for idx, (sub, master) in enumerate((
        (bytes(20), bytes(range(0x10, 0x24))),
        (bytes([0xFF] * 20), bytes(range(0xA0, 0xB4))),
        (bytes(range(20)), bytes(range(0x40, 0x54))),
        (addr_pattern(0x33), addr_pattern(0x77)),
    )):
        yield [(sub, master)], sub, (idx % 2 == 1)
        yield [(sub, master)], master, False

    anchor_sub = bytes(range(1, 21))
    anchor_master = bytes(range(0x80, 0x80 + 20))
    yield [(anchor_sub, anchor_master)], anchor_sub, True
    for pos in range(20):
        yield [(anchor_sub, anchor_master)], flip_byte(anchor_sub, pos, 0x01), False
        yield [(anchor_sub, anchor_master)], flip_byte(anchor_sub, pos, 0x80), False

    for size in (2, 3, 5, 8, 12):
        entries = [(addr_pattern(10 * size + i), addr_pattern(150 + 3 * i)) for i in range(size)]
        for pick in range(size):
            yield entries, entries[pick][0], False
        yield entries, addr_pattern(0xFE), False
        yield entries, entries[0][1], False
        for pos in (0, 7, 15, 16, 19):
            yield entries, flip_byte(entries[-1][0], pos, 0x01), False

    rng = lcg(0x115_AF60)
    for step in range(96):
        n = step % 11
        seen_keys = set()
        entries = []
        while len(entries) < n:
            k = addr_from_rng(rng)
            if k not in seen_keys:
                seen_keys.add(k)
                entries.append((k, addr_from_rng(rng)))
        if n > 0 and step % 2 == 0:
            user = entries[step % n][0]
        elif n > 0 and step % 5 == 0:
            user = flip_byte(entries[0][0], step % 20, 0x04)
        else:
            user = addr_from_rng(rng)
        yield entries, user, False


def master_lookup_rows(image, patches=None, sink=None):
    rig = SubAccountLookupRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for entries, user, corrupt_single_hash in master_lookup_cases():
        rig.load_tracker(entries, user, corrupt_single_hash=corrupt_single_hash)
        ret = rig.run(MASTER_LOOKUP, {x.RDI: SRET_PTR, x.RSI: TRACKER_BASE, x.RDX: USER_PTR})
        if ret != SRET_PTR:
            raise x.EvidenceError("sret return mismatch: %#x" % ret)
        tag = rig.memory.read(SRET_PTR, 1)
        if tag > 1:
            raise x.EvidenceError("non-option tag %#x" % tag)
        master = rig.memory.bytes_at(SRET_PTR + 1, 20).hex() if tag == 1 else "-"
        yield f"{fmt_entries(entries)}\t{user.hex()}\t{tag}\t{master}"

    if patches is None:
        oob_entries = [(addr_pattern(1), addr_pattern(2)), (addr_pattern(3), addr_pattern(4))]
        rig.load_tracker(oob_entries, oob_entries[0][0])
        rig.force_oob_idx = True
        rig.last_panic = None
        try:
            rig.run(MASTER_LOOKUP, {x.RDI: SRET_PTR, x.RSI: TRACKER_BASE, x.RDX: USER_PTR})
            raise x.EvidenceError("expected panic_bounds_check on idx == len")
        except x.Panicked:
            if rig.last_panic != (2, 2, MAP_RS_LOC):
                raise x.EvidenceError("unexpected panic_bounds_check args: %r" % (rig.last_panic,))
        finally:
            rig.force_oob_idx = False


MASTER_LOOKUP_CONTROLS = (  # (address, original, replacement)
    (0x366AF6C, 0x58, 0x50),  # entries.len offset +0x58 -> +0x50
    (0x366AF70, 0x74, 0x75),  # len == 0 je -> jne
    (0x366AF75, 0x01, 0x02),  # cmp rbx, 1 -> cmp rbx, 2
    (0x366AF84, 0x08, 0x09),  # len==1 entry0 key[0..16] offset +8 -> +9
    (0x366AF8D, 0x10, 0x11),  # len==1 user[16..20] offset +0x10 -> +0x11
    (0x366AF92, 0x18, 0x19),  # len==1 entry0 key[16..20] offset +0x18 -> +0x19
    (0x366AFA3, 0xFF, 0xFE),  # len==1 cmp ecx, 0xffff -> 0xfffe
    (0x366AFB5, 0x48, 0x40),  # len>=2 lea r14, [rsi + 0x48] -> [rsi + 0x40]
    (0x366AFB9, 0x80, 0x88),  # len>=2 seed0 offset +0x80 -> +0x88
    (0x366AFC3, 0x88, 0x80),  # len>=2 seed1 offset +0x88 -> +0x80
    (0x366AFDF, 0x74, 0x75),  # len>=2 test al, 1; je -> jne
    (0x366AFE4, 0x73, 0x72),  # bounds check jae -> jb (triggers panic_bounds_check)
    (0x366AFF4, 0x04, 0x05),  # stride shl rcx, 4 (48 B) -> shl rcx, 5 (96 B)
    (0x366AFF8, 0x2C, 0x28),  # val[16..20] offset +0x2c -> +0x28
    (0x366B001, 0x1C, 0x18),  # val[0..16] offset +0x1c -> +0x18
    (0x366B008, 0x01, 0x00),  # Option::Some tag mov dl, 1 -> mov dl, 0
)


# --------------------------------------------------------------------------- new_sub_account_user
NEW_SUB_USER, NEW_SUB_USER_END = 0x366ACA0, 0x366AF57
NEW_SUB_USER_HEADER = "master\tpresent\texisting_count\tyear\tordinal\tsecs\tnanos\ttag\tderived"
DERIVE_ARENA = 0x40000
DERIVE_SRET = x.HEAP_BASE
DERIVE_TRACKER = x.HEAP_BASE + 0x100
DERIVE_MASTER = x.HEAP_BASE + 0x200
DERIVE_DT = x.HEAP_BASE + 0x240
DERIVE_VEC = x.HEAP_BASE + 0x280
DERIVE_ALLOC_BASE = x.HEAP_BASE + 0x1000


class DeriveAddressRig(x.Machine):
    """Interprets 0x366aca0..0x366af57 with 100% live #115 ethabi::encode + tiny_keccak::Keccak::v256."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.rel = image.relative()
        for slot, tgt in self.rel.items():
            self.memory.statics[slot] = tgt
        self.alloc_ptr = DERIVE_ALLOC_BASE
        self.alloc_sizes = {}
        self.force_oom = False
        self.oom_args = None
        self.present = False
        self.existing_count = 0

        hooks = {
            MASTER_MAP_GET: self._master_get,
            0x6355830: self._malloc,
            0x635A7A0: self._realloc,
            0x635DE30: self._sdallocx,
            0x141E264: self._oom,
            0x141E251: self._oom,
        }
        for slot, syn, fn in (
            (0x64DF480, 0xF0000010, self._malloc),
            (0x64DF488, 0xF0000018, self._calloc),
            (0x64DF4B0, 0xF0000020, self._realloc),
            (0x64DF4A0, 0xF0000030, self._sdallocx),
            (0x64DF508, 0xF0000040, self._memcpy),
            (0x64DF510, 0xF0000050, self._memset),
        ):
            self.memory.statics[slot] = syn
            hooks[syn] = fn

        self.calls = dict(hooks)
        self.slots = dict(hooks)
        self.real = AllBut(hooks)

    def _alloc(self, size):
        if self.force_oom:
            return 0
        ptr = self.alloc_ptr
        step = max(size, 16)
        self.alloc_ptr = (ptr + step + 15) & ~15
        if self.alloc_ptr > x.HEAP_BASE + DERIVE_ARENA:
            raise x.Halt("derive arena exhausted")
        self.alloc_sizes[ptr] = size
        return ptr

    def _malloc(self, m):
        m.regs[x.RAX] = self._alloc(m.regs[x.RDI])

    def _calloc(self, m):
        n = m.regs[x.RDI] * m.regs[x.RSI]
        ptr = self._alloc(n)
        if ptr:
            m.memory.put_bytes(ptr, bytes(n))
        m.regs[x.RAX] = ptr

    def _realloc(self, m):
        old, new_sz = m.regs[x.RDI], m.regs[x.RSI]
        ptr = self._alloc(new_sz)
        if ptr and old and old in self.alloc_sizes:
            cp = min(self.alloc_sizes[old], new_sz)
            m.memory.put_bytes(ptr, m.memory.bytes_at(old, cp))
        m.regs[x.RAX] = ptr

    def _sdallocx(self, m):
        pass

    def _memcpy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n > 0x10000:
            raise x.Halt("memcpy too large: %#x" % n)
        m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    def _memset(self, m):
        dst, val, n = m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.regs[x.RDX]
        if n > 0x10000:
            raise x.Halt("memset too large: %#x" % n)
        m.memory.put_bytes(dst, bytes([val]) * n)
        m.regs[x.RAX] = dst

    def _oom(self, m):
        self.oom_args = (m.regs[x.RDI], m.regs[x.RSI])
        raise x.Panicked("handle_alloc_error")

    def _master_get(self, m):
        if m.regs[x.RDI] != DERIVE_TRACKER or m.regs[x.RSI] != DERIVE_MASTER:
            raise x.Halt("unexpected master_get args")
        if not self.present:
            m.regs[x.RAX] = 0
            return
        # Vec<SubAccount> layout: (+0x00 cap, +0x08 ptr, +0x10 len)
        m.memory.write(DERIVE_VEC + 0x00, 8, self.existing_count + 4)
        m.memory.write(DERIVE_VEC + 0x08, 8, DERIVE_VEC + 0x40)
        m.memory.write(DERIVE_VEC + 0x10, 8, self.existing_count)
        m.regs[x.RAX] = DERIVE_VEC

    def derive(self, master, present, existing_count, year, ordinal, secs, nanos):
        mem = self.memory
        mem.reset(DERIVE_ARENA)
        self.alloc_ptr = DERIVE_ALLOC_BASE
        self.alloc_sizes = {}
        self.present = present
        self.existing_count = existing_count
        mem.put_bytes(DERIVE_MASTER, master)
        # chrono NaiveDate packed i32: (year << 13) | (ordinal << 4) | flags
        date_packed = (((year & 0x7FFFF) << 13) | ((ordinal & 0x1FF) << 4)) & 0xFFFFFFFF
        mem.write(DERIVE_DT + 0, 4, date_packed)
        mem.write(DERIVE_DT + 4, 4, secs)
        mem.write(DERIVE_DT + 8, 4, nanos)
        mem.put_bytes(DERIVE_SRET, bytes([0xCC] * 24))
        ret = self.run(
            NEW_SUB_USER,
            {x.RDI: DERIVE_SRET, x.RSI: DERIVE_TRACKER, x.RDX: DERIVE_MASTER, x.RCX: DERIVE_DT},
        )
        if ret != DERIVE_SRET:
            raise x.EvidenceError("sret return mismatch: %#x" % ret)
        tag = mem.read(DERIVE_SRET, 2)
        derived = mem.bytes_at(DERIVE_SRET + 2, 20)
        return tag, derived


def new_sub_account_user_cases():
    m0 = bytes(20)
    m1 = bytes(range(1, 21))
    m2 = bytes([0xFF] * 20)
    m3 = addr_pattern(0x55)

    # 1. Master absent vs present with n=0 (both must produce identical address!)
    yield m1, False, 0, 2024, 1, 0, 0
    yield m1, True, 0, 2024, 1, 0, 0
    # 2. Varying existing_count n across boundaries
    for n in (1, 2, 9, 10, 79, 80, 1000, 0xFFFF_FFFF, (1 << 63) - 1):
        yield m1, True, n, 2024, 180, 43200, 500_000_000
    # 3. Epoch, pre-epoch clamping, and BCE (year <= 0) calendar paths
    for year, ordinal, secs, nanos in (
        (1970, 1, 0, 0),            # exact Unix epoch -> 0 ms
        (1970, 1, 0, 999_999),      # sub-ms -> still 0 ms
        (1970, 1, 0, 1_000_000),    # 1 ms
        (1970, 1, 1, 0),            # 1000 ms
        (1969, 365, 86399, 999_999_999),  # -1 ms -> clamped to 0
        (1969, 1, 0, 0),            # pre-epoch year > 0 -> clamped to 0
        (1900, 60, 12345, 678_901_234),   # non-leap century, pre-epoch
        (1, 1, 0, 0),               # year == 1 (smallest year > 0)
        (0, 1, 0, 0),               # year == 0 (enters year <= 0 branch)
        (-1, 365, 86399, 999_999_999),    # negative BCE year
        (-400, 60, 3600, 123_000_000),    # 400-year cycle boundary in BCE
        (2000, 60, 0, 0),           # 2000-02-29 (divisible by 400 leap year)
        (2000, 366, 86399, 999_000_000),  # 2000-12-31 leap year end
        (2024, 60, 43200, 1_999_999),     # 2024-02-29 leap day + ns truncation
        (2025, 1, 0, 0),            # post-leap year Jan 1
        (2100, 60, 0, 0),           # 2100-03-01 (divisible by 100 non-leap)
        (2400, 60, 0, 0),           # 2400-02-29 (divisible by 400 leap)
        (9999, 365, 86399, 999_999_999),  # far future
    ):
        yield m3, True, 3, year, ordinal, secs, nanos
    # 4. Distinct master address boundaries (zeros, 0xff, single-byte differences)
    yield m0, False, 0, 2025, 100, 1234, 567_000_000
    yield m2, True, 7, 2025, 100, 1234, 567_000_000
    for pos in (0, 15, 16, 19):
        yield flip_byte(m1, pos, 0x01), True, 1, 2025, 200, 10, 2_000_000
    # 5. Deterministic LCG vectors
    rng = lcg(0x115_ACA0)
    for step in range(16):
        master = addr_from_rng(rng)
        present = bool(step % 3 != 0)
        n = (next(rng) % 200) if present else 0
        year = 1970 + (next(rng) % 100)
        ordinal = 1 + (next(rng) % 365)
        secs = next(rng) % 86400
        nanos = next(rng) % 1_000_000_000
        yield master, present, n, year, ordinal, secs, nanos


def new_sub_account_user_rows(image, patches=None, sink=None):
    rig = DeriveAddressRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for master, present, n, year, ordinal, secs, nanos in new_sub_account_user_cases():
        tag, derived = rig.derive(master, present, n, year, ordinal, secs, nanos)
        yield f"{master.hex()}\t{int(present)}\t{n}\t{year}\t{ordinal}\t{secs}\t{nanos}\t{tag:#x}\t{derived.hex()}"

    # Explicit OOM probe on unpatched binary covering 0x366af27..0x366af36 (handle_alloc_error(1, 16)).
    if patches is None:
        rig.force_oom = True
        rig.oom_args = None
        try:
            rig.derive(bytes(20), True, 1, 2024, 1, 0, 0)
            raise x.EvidenceError("expected handle_alloc_error on OOM")
        except x.Panicked:
            if rig.oom_args != (1, 16):
                raise x.EvidenceError("unexpected OOM args: %r" % (rig.oom_args,))
        finally:
            rig.force_oom = False


NEW_SUB_USER_CONTROLS = (  # (address, original, replacement)
    (0x366ACC6, 0x84, 0x85),  # master lookup null check je -> jne
    (0x366ACCE, 0x10, 0x08),  # existing_count offset [rax+0x10] -> [rax+0x08]
    (0x366ACFE, 0x0D, 0x0E),  # NaiveDate year shift sar 13 -> sar 14
    (0x366AD09, 0x7F, 0x7E),  # year > 0 branch jg -> jle
    (0x366AD35, 0x04, 0x05),  # NaiveDate ordinal shift shr 4 -> shr 5
    (0x366AD42, 0xB5, 0xB4),  # Gregorian 1461 factor -> 1460
    (0x366AD6E, 0xC5, 0xC4),  # epoch day offset -719163 -> -719164
    (0x366AD78, 0x80, 0x81),  # seconds/day 86400 -> 86401
    (0x366AD8F, 0xE8, 0xE9),  # ms/sec 1000 -> 1001
    (0x366AD9D, 0x4F, 0x4E),  # pre-epoch clamp cmovg -> cmovle
    (0x366ADB2, 0x10, 0x0F),  # "createSubAccount" len 16 -> 15
    (0x366AE66, 0x88, 0x89),  # Keccak-256 rate 136 -> 137
    (0x366AEF8, 0x02, 0x03),  # derived address copy offset [rbx+2] -> [rbx+3]
    (0x366AEFD, 0x01, 0x02),  # TAG_SUCCESS 0x1a2 -> 0x2a2
)


def mutate(image, rows_fn, address, original, replacement, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x" % address)
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, rows_fn(image, {address: replacement})):
            changed += want != got
    except (x.Halt, x.EvidenceError, x.Panicked):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def section(image, name, start, end, header, rows_fn, controls, table_path):
    if image.exact_fde(start) != (start, end):
        raise x.EvidenceError("%s FDE moved" % name)
    sink = []
    machine_rows = list(rows_fn(image, None, sink))
    seen = set().union(*(m.seen for m in sink))
    results = [mutate(image, rows_fn, *row, machine_rows) for row in controls]
    body = [row.va for row in x.decode_range(image, start, end)]
    missed = [hex(va) for va in body if va not in seen]
    table = header + "\n" + "\n".join(machine_rows) + "\n"
    offset = image.offset(start)
    return table, {
        "start": hex(start), "end": hex(end), "instructions": len(body), "not_executed": missed,
        "body_sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
        "controls": results,
        "rows": {"path": str(table_path.relative_to(ROOT)), "count": len(machine_rows),
                 "sha256": hashlib.sha256(table.encode()).hexdigest()},
    }


EXPECTED_OFFLINE_LOG_EXACT = ['is_sub_account: 200 rows, 13 controls (0x366b040..0x366b0c6)', 'master_lookup: 216 rows, 16 controls (0x366af60..0x366b035)', 'new_sub_account_user: 51 rows, 14 controls (0x366aca0..0x366af57)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    result = {"target_sha256": x.SHA256, "sections": {}}
    tables = {}

    for name, start, end, header, rows_fn, controls, filename in (
        ("is_sub_account", IS_SUB_ACCOUNT, IS_SUB_ACCOUNT_END, IS_SUB_ACCOUNT_HEADER,
         is_sub_account_rows, IS_SUB_ACCOUNT_CONTROLS, "sub_account_is_sub_account_115.tsv"),
        ("master_lookup", MASTER_LOOKUP, MASTER_LOOKUP_END, MASTER_LOOKUP_HEADER,
         master_lookup_rows, MASTER_LOOKUP_CONTROLS, "sub_account_master_lookup_115.tsv"),
        ("new_sub_account_user", NEW_SUB_USER, NEW_SUB_USER_END, NEW_SUB_USER_HEADER,
         new_sub_account_user_rows, NEW_SUB_USER_CONTROLS, "sub_account_derive_address_115.tsv"),
    ):
        path = TESTS / filename
        tables[path], info = section(image, name, start, end, header, rows_fn, controls, path)
        result["sections"][name] = info

    text = json.dumps(result, indent=1) + "\n"
    if write:
        for table_path, table in tables.items():
            table_path.write_text(table)
        RESULT.write_text(text)
    else:
        for table_path, table in tables.items():
            if table_path.read_text() != table:
                raise x.EvidenceError("stored rows differ: %s" % table_path)
        if RESULT.read_text() != text:
            raise x.EvidenceError("stored result differs")
    for name, info in result["sections"].items():
        print("%s: %d rows, %d controls (%s..%s)" % (name, info["rows"]["count"], len(info["controls"]),
                                                      info["start"], info["end"]))


if __name__ == "__main__":
    main()
