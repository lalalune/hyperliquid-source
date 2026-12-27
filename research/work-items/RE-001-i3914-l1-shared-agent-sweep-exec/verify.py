"""RE-001 #3914: node #115 agent maintenance sweep 0x3be7fc0 executed end to end on target bytes.

The node binary is never executed. tools/x86_115.py interprets the target's own instructions from the pinned ELF.
Executed for real: the sweep 0x3be7fc0 and every function it reaches by direct call or through the RELATIVE slots
listed in SLOT_REAL (the four IndexMap retain passes and their closures, the owner-set lookup, the pair collection
and its IntoIter, the pending-map lookup and insert with table growth, the chrono time arithmetic behind the
six-second deadline, the BTreeSet insert, the nonce prune, the SipHash writer), plus the target's own BTreeSet insert
0x3900d60 used to build the input sets. Hooks: the allocator (malloc, sdallocx, realloc), memcpy, memmove, memset,
memcmp and the panic slots.

    python3 -B research/work-items/RE-001-i3914-l1-shared-agent-sweep-exec/verify.py [--write]

--write regenerates records.json and src/node115-agent-erase-state/tests/sweep_vectors.tsv.
"""
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402,F401
from x86_115 import RAX, RCX, RDI, RDX, RSI, HEAP_BASE, Halt, Machine, load_image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M64 = (1 << 64) - 1

SWEEP = 0x3be7fc0           # maintenance sweep (caller 0x2be4149 through slot 0x64e7908)
SET_INSERT = 0x3900d60      # BTreeSet<([u8; 20], time)> insert, used to build inputs (also called by the sweep)
HASH = 0x4717440            # SipHash-1-3 of a 20-byte key with (k0, k1)
CALLER_SITE, CALLER_SLOT = 0x2be4149, 0x64e7908
SLOT_REAL = {  # RELATIVE slots whose targets run as target code
    0x64e9588: 0x43bc600,   # RawVec<[u8; 20]>::grow_one (removed-key Vecs)
    0x64ea660: 0x3edbd80,   # pending-map RawTable reserve_rehash
    0x64e63d0: 0x3ee2470,   # pending-map entries reserve (0x3ec7f10)
    0x64e63c8: 0x43bbe90,   # pending-map entries grow_one (0x3ec7f10)
    0x64e0f70: 0x15ed960,   # chrono: f64 seconds (6.0 at 0x458e08) to a duration
    0x64e0f78: 0x162a9a0,   # chrono: NaiveTime overflowing add
    0x64e0aa0: 0x16290d0,   # chrono: NaiveDate add days
    0x64e1890: 0x63efe40,   # f64 rounding helper reached from 0x15ed960
}
SLOTS = {
    0x64df480: "malloc", 0x64df4a0: "sdallocx", 0x64df508: "memcpy", 0x64df568: "memmove",
    0x64df750: "memset", 0x64dfb50: "memcmp", 0x64df490: "handle_alloc_error", 0x64df4c0: "panic_in_cleanup",
    0x64df588: "realloc", 0x64df580: "rallocx", 0x64df590: "mallocx", 0x64df498: "raw_vec_error",
    0x64df520: "panic_const", 0x64df570: "panic_570", 0x64df620: "panic_bounds", 0x64df6d0: "panic_6d0",
    0x64df730: "panic_730", 0x64df770: "panic_770", 0x64df830: "panic_830", 0x64df848: "panic_sub",
    0x64df6b8: "panic", 0x64df5d0: "panic_5d0",
}
EMPTY_GROUP = 0x450150      # static 16 x 0xFF control group of an unallocated table
MAX_TIME = 0x4679d0         # 12-byte maximum date-time used when the deadline overflows

TRACKER = HEAP_BASE + 0x1000
OWNERS = HEAP_BASE + 0x1400
NOW = HEAP_BASE + 0x1500
KEYBUF = HEAP_BASE + 0x1600
ARENA = HEAP_BASE + 0x10000
ARENA_END = HEAP_BASE + 0x3F0000
HOOK_BASE = 0xC0DE0000
VECTORS = ROOT / "src/node115-agent-erase-state/tests/sweep_vectors.tsv"

PRIMARY, NAMED, A2U, NONCES, PENDING = 0x0, 0x48, 0x90, 0xd8, 0x120
LAYOUT = {  # name: (stride, hash offset, key offset), read from the passes that walk them
    "primary": (0x40, 0x20, 0x28),   # (valid_until date/secs/nanos, agent [u8; 20], hash, owner)
    "named": (0x38, 0x18, 0x20),     # (Vec<ExtraAgent> cap/ptr/len, hash, owner); ExtraAgent = 0x38 bytes
    "a2u": (0x30, 0x00, 0x08),       # (hash, agent, user)
    "nonces": (0x40, 0x20, 0x28),    # (VecDeque<u64> cap/ptr/head/len, hash, key)
    "pending": (0x38, 0x00, 0x20),   # (hash, BTreeSet root/height/len, owner)
    "owners": (0x20, 0x00, 0x08),    # IndexSet<[u8; 20]> from 0x2a8ccc0: (hash, key)
}
NODE_LEN, NODE_EDGES, LEAF_SIZE, INTERNAL_SIZE = 0x16a, 0x170, 0x170, 0x1d0   # BTreeSet<([u8; 20], time)> nodes
EXTRA = 0x38                # ExtraAgent: name String (cap, ptr, len), valid_until at +0x18, agent at +0x24


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------------------------- model (independent)

def rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & M64


def sip13(k0, k1, data):
    v = [k0 ^ 0x736f6d6570736575, k1 ^ 0x646f72616e646f6d, k0 ^ 0x6c7967656e657261, k1 ^ 0x7465646279746573]

    def rnd():
        v[0] = (v[0] + v[1]) & M64; v[1] = rotl(v[1], 13) ^ v[0]; v[0] = rotl(v[0], 32)
        v[2] = (v[2] + v[3]) & M64; v[3] = rotl(v[3], 16) ^ v[2]
        v[0] = (v[0] + v[3]) & M64; v[3] = rotl(v[3], 21) ^ v[0]
        v[2] = (v[2] + v[1]) & M64; v[1] = rotl(v[1], 17) ^ v[2]; v[2] = rotl(v[2], 32)

    full = len(data) // 8 * 8
    for at in range(0, full, 8):
        m = int.from_bytes(data[at:at + 8], "little")
        v[3] ^= m
        rnd()
        v[0] ^= m
    m = int.from_bytes(data[full:], "little") | (len(data) & 0xFF) << 56
    v[3] ^= m
    rnd()
    v[0] ^= m
    v[2] ^= 0xFF
    for _ in range(3):
        rnd()
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def signed32(x):
    return x - (1 << 32) if x & 0x80000000 else x


def time_key(t):
    """Order of a (packed date, seconds, nanos) time: signed date, then unsigned words."""
    return (signed32(t[0]), t[1], t[2])


def year_start(y):
    """Days from the start of a 400-year cycle (year 0, a leap year) to 1 January of year y (0 <= y < 400)."""
    return 365 * y + (y + 3) // 4 - (y + 99) // 100 + (y + 399) // 400


def packed_date(ce_day):
    """chrono 0.4 NaiveDate (year << 13 | ordinal << 4 | flags) for a proleptic-Gregorian CE day number."""
    cycle, rem = divmod(ce_day + 365, 146097)
    y = max(k for k in range(400) if year_start(k) <= rem)
    leap = y % 4 == 0 and (y % 100 != 0 or y == 0)
    flags = (0 if leap else 8) | ((year_start(y) + 3) % 7 + 1)
    return (((cycle * 400 + y) << 13) | ((rem - year_start(y) + 1) << 4) | flags) & 0xFFFFFFFF


MAX_DAY = 95745399          # CE day of 262142-12-31, chrono's last date


def after_six(day, sec, nanos):
    """The deadline the sweep schedules: six seconds later, a leap second consumed, the maximum on date overflow."""
    total = sec + 6
    nanos = nanos - 10**9 if nanos >= 10**9 else nanos
    day += total // 86400
    if day > MAX_DAY:
        return None
    return (packed_date(day), total % 86400, nanos)


def floor_of(clock):
    """Nonce floor for an exchange clock (day, sec, nanos): milliseconds since 1970 (clamped at 0) minus two days."""
    day, sec, nanos = clock
    ms = max((day - 719163) * 86_400_000 + sec * 1000 + nanos // 1_000_000, 0)
    return max(ms - 172_800_000, 0)


VARIANTS = {   # alternative readings; each must be refuted by at least one target run
    "expired_at_equality": "an agent whose valid_until equals now is already expired",
    "unsigned_date": "the packed date word compares unsigned",
    "absent_owner_kept": "agents of owners missing from the owner set are kept unless expired",
    "empty_named_owner_kept": "an owner whose named list becomes empty keeps its entry",
    "pairs_by_owner_only": "a link is scheduled only when its owner is missing (removed keys ignored)",
    "pairs_in_link_order": "links are scheduled in agent_to_user order instead of (agent, owner) order",
    "pending_replaced": "a scheduled owner's pending set is replaced, not extended",
    "deadline_is_now": "the deadline is the sweep time itself",
    "nonce_floor_inclusive": "nonces equal to the floor are pruned too",
    "empty_nonce_row_kept": "a nonce row with no values left is kept",
}


def model(case, variant=None):
    """Expected state after 0x3be7fc0, from the reading in the README (independent of the run)."""
    def tk(t):
        return (t[0] if variant == "unsigned_date" else signed32(t[0]), t[1], t[2])
    now = tk(case["now_words"])
    owners = set(case["owners"])
    removed = set()

    def keep(owner, until):
        if owner not in owners and variant != "absent_owner_kept":
            return False
        if until is None:
            return True
        return tk(until) > now if variant == "expired_at_equality" else tk(until) >= now

    primary = []
    for owner, agent, until in case["primary"]:
        if keep(owner, until):
            primary.append((owner, agent, until))
        else:
            removed.add(agent)
    named = []
    for owner, rows in case["named"]:
        kept = []
        for name, agent, until in rows:
            if keep(owner, until):
                kept.append((name, agent, until))
            else:
                removed.add(agent)
        if kept or variant == "empty_named_owner_kept":
            named.append((owner, kept))
    pairs = [(a, u) for a, u in case["a2u"] if u not in owners or (a in removed and variant != "pairs_by_owner_only")]
    pairs = list(dict.fromkeys(pairs)) if variant == "pairs_in_link_order" else sorted(set(pairs))
    deadline = after_six(*case["now"]) or MAX_WORDS
    if variant == "deadline_is_now":
        deadline = tuple(case["now_words"])
    pending = [(o, set(rows)) for o, rows in case["pending"]]
    replaced = set()
    for a, u in pairs:
        row = next((r for r in pending if r[0] == u), None)
        if row is None:
            row = (u, set())
            pending.append(row)
        if variant == "pending_replaced" and u not in replaced:
            row[1].clear()
            replaced.add(u)
        row[1].add((a, deadline))
    floor = case["floor"]
    nonces = []
    for key, cap, head, values in case["nonces"]:
        k = 0
        while k < len(values) and (values[k] < floor or (variant == "nonce_floor_inclusive" and values[k] == floor)):
            k += 1
        if k < len(values) or variant == "empty_nonce_row_kept":
            nonces.append((key, cap, (head + k) % cap if cap else 0, values[k:]))
    return dict(primary=primary, named=named,
                pending=[(o, sorted(rows, key=lambda r: (r[0], tk(r[1])))) for o, rows in pending],
                nonces=nonces, pairs=pairs, removed=removed)


def buckets_for(cap):
    if cap < 8:
        return 4 if cap < 4 else 8
    adjusted = cap * 8 // 7
    return 1 << (adjusted - 1).bit_length()


def capacity_of(mask):
    return mask if mask < 8 else (mask + 1) // 8 * 7


def table_model(hashes, buckets):
    """Control bytes and index slots after inserting hashes[i] in order into a fresh table."""
    mask = buckets - 1
    ctrl = [0xFF] * (buckets + 16)
    slots = {}
    for idx, h in enumerate(hashes):
        pos, stride = h & mask, 0
        while True:
            group = ctrl[pos:pos + 16]
            free = [j for j, c in enumerate(group) if c & 0x80]
            if free:
                at = (pos + free[0]) & mask
                if not ctrl[at] & 0x80:
                    at = [j for j, c in enumerate(ctrl[:16]) if c & 0x80][0]
                break
            stride += 16
            pos = (pos + stride) & mask
        h2 = h >> 57
        ctrl[at] = h2
        ctrl[((at - 16) & mask) + 16] = h2
        slots[at] = idx
    return ctrl, slots


# ---------------------------------------------------------------------------------------------- emulation

class Panicked(Exception):
    pass


class Harness:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = m = Machine(image, patches)
        m.step_limit = 5_000_000
        for slot, target in SLOT_REAL.items():
            m.memory.statics[slot] = target
        for k, (slot, role) in enumerate(sorted(SLOTS.items())):
            fake = HOOK_BASE + 0x10 * k
            m.memory.statics[slot] = fake
            m.slots[fake] = getattr(self, "h_" + role, None) or self.panic_hook(role)

    def rd(self, a, n=8):
        return self.m.memory.read(a, n)

    def wr(self, a, v, n=8):
        self.m.memory.write(a, n, v)

    def put(self, a, data):
        self.m.memory.put_bytes(a, data)

    def get(self, a, n):
        return self.m.memory.bytes_at(a, n)

    # allocator and libc ----------------------------------------------------------------------------
    def alloc(self, size):
        at = self.arena
        self.arena += (max(size, 1) + 15) & ~15
        require(self.arena <= ARENA_END, "arena exhausted")
        self.live[at] = size
        return at

    def h_malloc(self, m):
        m.regs[RAX] = self.alloc(m.regs[RDI])
        self.mallocs += 1

    def h_sdallocx(self, m):
        ptr, size = m.regs[RDI], m.regs[RSI]
        require(self.live.get(ptr) == size, "free of a live allocation with its size (%#x, %d)" % (ptr, size))
        del self.live[ptr]
        self.frees.append(size)

    def h_realloc(self, m):
        ptr, size = m.regs[RDI], m.regs[RSI]
        old = self.live.pop(ptr)
        new = self.alloc(size)
        m.memory.copy(new, ptr, min(old, size))
        self.reallocs += 1
        m.regs[RAX] = new

    def h_memcpy(self, m):
        dst, src, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        lo, hi = sorted((dst, src))
        require(n == 0 or lo + n <= hi, "memcpy ranges do not overlap")
        if n:
            m.memory.copy(dst, src, n)
        m.regs[RAX] = dst

    def h_memmove(self, m):
        dst, src, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[RAX] = dst

    def h_memset(self, m):
        ptr, byte, n = m.regs[RDI], m.regs[RSI] & 0xFF, m.regs[RDX]
        m.memory.put_bytes(ptr, bytes([byte]) * n)
        m.regs[RAX] = ptr

    def h_memcmp(self, m):
        a, b, n = m.memory.bytes_at(m.regs[RDI], m.regs[RDX]), m.memory.bytes_at(m.regs[RSI], m.regs[RDX]), m.regs[RDX]
        r = 0
        for x, y in zip(a, b):
            if x != y:
                r = x - y
                break
        m.regs[RAX] = r & M64
        self.memcmps += 1

    def h_unexpected(self, m):
        raise Halt("call outside the modelled flows")

    def panic_hook(self, role):
        def hook(m):
            raise Panicked((role, m.regs[RDI], m.regs[RSI]))
        return hook

    # building --------------------------------------------------------------------------------------
    def call(self, entry, args):
        self.m.real = frozenset({entry}) | REACH
        return self.m.run(entry, args)

    def target_hash(self, k0, k1, key):
        self.put(KEYBUF, key)
        h = self.call(HASH, {RDI: k0, RSI: k1, RDX: KEYBUF})
        require(h == sip13(k0, k1, key), "0x4717440 is SipHash-1-3 over the 20 key bytes")
        return h

    def build_map(self, base, kind, rows, keys, spare=0):
        """IndexMap at base: rows[i] is the entry body (bytes, hash and key slots zero), keys[i] its 20-byte key."""
        stride, hoff, koff = LAYOUT[kind]
        k0, k1 = self.case["hashers"][kind]
        n = len(rows)
        cap = n + spare
        ptr = self.alloc(cap * stride) if cap else 8
        hashes = []
        for i, (body, key) in enumerate(zip(rows, keys)):
            h = self.target_hash(k0, k1, key)
            hashes.append(h)
            e = bytearray(body)
            e[hoff:hoff + 8] = h.to_bytes(8, "little")
            e[koff:koff + 20] = key
            self.put(ptr + i * stride, bytes(e))
        if n == 0 and not self.case.get("alloc_empty_table"):
            ctrl, mask, growth = EMPTY_GROUP, 0, 0
        else:
            buckets = buckets_for(max(n, 1))
            size = ((8 * buckets + 15) & ~15) + buckets + 16
            mem = self.alloc(size)
            ctrl = mem + ((8 * buckets + 15) & ~15)
            cbytes, slots = table_model(hashes, buckets)
            self.put(ctrl, bytes(cbytes))
            for slot, idx in slots.items():
                self.wr(ctrl - 8 * (slot + 1), idx)
            mask, growth = buckets - 1, capacity_of(buckets - 1) - n
        for k, v in enumerate((cap, ptr, n, ctrl, mask, growth, n, k0, k1)):
            self.wr(base + 8 * k, v)
        return hashes

    def build_set(self, at, rows):
        """BTreeSet<([u8; 20], time)> at `at`, built by the target's own insert 0x3900d60."""
        for k in range(3):
            self.wr(at + 8 * k, 0)
        for key, t in rows:
            self.put(KEYBUF, key + struct.pack("<III", *t))
            self.call(SET_INSERT, {RDI: at, RSI: KEYBUF})

    def walk_set(self, at):
        root, height, length = self.rd(at), self.rd(at + 8), self.rd(at + 16)
        out, nodes = [], []

        def walk(node, h):
            nodes.append((node, INTERNAL_SIZE if h else LEAF_SIZE))
            n = self.rd(node + NODE_LEN, 2)
            require(1 <= n <= 11 or (node == root and h == 0 and n == 0), "node length")
            for i in range(n + 1):
                if h:
                    child = self.rd(node + NODE_EDGES + 8 * i)
                    require(self.rd(child + 0x160) == node and self.rd(child + 0x168, 2) == i, "parent links")
                    walk(child, h - 1)
                if i < n:
                    raw = self.get(node + 0x20 * i, 32)
                    out.append((raw[:20], struct.unpack("<III", raw[20:])))
        if root:
            walk(root, height)
        require(len(out) == length, "set length word")
        return out, nodes

    def read_map(self, base, kind):
        stride, hoff, koff = LAYOUT[kind]
        cap, ptr, n, ctrl, mask, growth, items, k0, k1 = [self.rd(base + 8 * k) for k in range(9)]
        require(items == n, "%s: table items == entries len" % kind)
        require((k0, k1) == tuple(self.case["hashers"][kind]), "%s hasher kept" % kind)
        rows = [self.get(ptr + i * stride, stride) for i in range(n)]
        # table invariant: every full slot names a distinct entry whose hash it holds, and each entry is found
        # by probing its own hash before an empty group
        found = {}
        if mask:
            cbytes = self.get(ctrl, mask + 1 + 16)
            for s in range(mask + 1):
                if not cbytes[s] & 0x80:
                    idx = self.rd(ctrl - 8 * (s + 1))
                    require(idx < n and idx not in found, "%s: slot %d names a distinct entry" % (kind, s))
                    h = int.from_bytes(rows[idx][hoff:hoff + 8], "little")
                    require(cbytes[s] == h >> 57, "%s: control byte is h2" % kind)
                    found[idx] = s
                require(cbytes[((s - 16) & mask) + 16] == cbytes[s], "%s: mirrored control byte" % kind)
            deleted = sum(1 for s in range(mask + 1) if cbytes[s] == 0x80)
            require(growth + n + deleted == capacity_of(mask), "%s: growth_left accounting" % kind)
        require(len(found) == n, "%s: every entry indexed" % kind)
        entries = []
        for i, row in enumerate(rows):
            h = int.from_bytes(row[hoff:hoff + 8], "little")
            require(h == sip13(k0, k1, row[koff:koff + 20]), "%s: stored hash" % kind)
            entries.append(row)
        return dict(cap=cap, ptr=ptr, ctrl=ctrl, mask=mask, growth=growth, rows=entries,
                    table=(ctrl - ((8 * (mask + 1) + 15) & ~15)) if mask else None)

    # run -------------------------------------------------------------------------------------------
    def put_until(self, until):
        return struct.pack("<III", *until) if until else bytes(12)

    def run(self, case):
        m = self.m
        m.memory.reset()
        self.case = case
        self.arena, self.live, self.frees, self.mallocs, self.memcmps, self.reallocs = ARENA, {}, [], 0, 0, 0
        self.put(NOW, struct.pack("<III", *case["now_words"]))
        spare = case["spare"]
        self.build_map(TRACKER + PRIMARY, "primary", [self.put_until(u) + a + bytes(0x20) for _, a, u in case["primary"]],
                       [o for o, _, _ in case["primary"]], spare)
        bodies = []
        for owner, rows in case["named"]:
            cap = len(rows) + case["extra_spare"]
            buf = self.alloc(cap * EXTRA) if cap else 8
            for i, (name, agent, until) in enumerate(rows):
                ncap = len(name) + (1 if name and i % 2 else 0)
                nptr = self.alloc(ncap) if ncap else 1
                if name:
                    self.put(nptr, name)
                self.put(buf + i * EXTRA, struct.pack("<QQQ", ncap, nptr, len(name)) + self.put_until(until) + agent)
            bodies.append(struct.pack("<QQQ", cap, buf, len(rows)) + bytes(0x20))
        self.build_map(TRACKER + NAMED, "named", bodies, [o for o, _ in case["named"]], spare)
        self.build_map(TRACKER + A2U, "a2u", [bytes(0x1c) + u for _, u in case["a2u"]], [a for a, _ in case["a2u"]], spare)
        bodies = []
        for key, cap, head, values in case["nonces"]:
            vp = self.alloc(8 * cap) if cap else 8
            for j in range(cap):
                self.wr(vp + 8 * j, 0xDEAD)
            for j, v in enumerate(values):
                self.wr(vp + 8 * ((head + j) % cap), v)
            bodies.append(struct.pack("<QQQQ", cap, vp, head, len(values)) + bytes(0x20))
        self.build_map(TRACKER + NONCES, "nonces", bodies, [n[0] for n in case["nonces"]], spare)
        bodies = []
        for owner, rows in case["pending"]:
            scratch = self.alloc(24)
            self.build_set(scratch, rows)
            bodies.append(bytes(8) + self.get(scratch, 24) + bytes(0x18))
            del self.live[scratch]
        self.build_map(TRACKER + PENDING, "pending", bodies, [o for o, _ in case["pending"]], case["pending_spare"])
        self.build_map(OWNERS, "owners", [bytes(0x20)] * len(case["owners"]), case["owners"])
        a2u_before = self.get(TRACKER + A2U, 0x48)
        self.frees, self.mallocs = [], 0
        try:
            self.call(SWEEP, {RDI: TRACKER, RSI: OWNERS, RDX: case["floor"], RCX: NOW})
        except Panicked as p:
            return dict(panic=list(map(str, p.args[0])))
        reach = set()

        def own(ptr, size):
            require(self.live.get(ptr) == size, "live allocation %#x of %d bytes" % (ptr, size))
            reach.add(ptr)

        out = {}
        pm = self.read_map(TRACKER + PRIMARY, "primary")
        out["primary"] = [(r[0x28:0x3c], r[0xc:0x20], self.until(r[0:12])) for r in pm["rows"]]
        nm = self.read_map(TRACKER + NAMED, "named")
        named = []
        for r in nm["rows"]:
            cap, buf, n = struct.unpack_from("<QQQ", r)
            if cap:
                own(buf, cap * EXTRA)
            rows = []
            for i in range(n):
                e = self.get(buf + i * EXTRA, EXTRA)
                ncap, nptr, nlen = struct.unpack_from("<QQQ", e)
                if ncap:
                    own(nptr, ncap)
                rows.append((self.get(nptr, nlen) if nlen else b"", e[0x24:0x38], self.until(e[0x18:0x24])))
            named.append((r[0x20:0x34], rows))
        out["named"] = named
        require(self.get(TRACKER + A2U, 0x48) == a2u_before, "agent_to_user header unchanged")
        am = self.read_map(TRACKER + A2U, "a2u")
        require([(r[8:0x1c], r[0x1c:0x30]) for r in am["rows"]] == list(case["a2u"]), "agent_to_user rows unchanged")
        nn = self.read_map(TRACKER + NONCES, "nonces")
        nonces = []
        for r in nn["rows"]:
            cap, vp, head, length = struct.unpack_from("<QQQQ", r)
            if cap:
                own(vp, 8 * cap)
            nonces.append((r[0x28:0x3c], cap, head, [self.rd(vp + 8 * ((head + j) % cap)) for j in range(length)]))
        out["nonces"] = nonces
        qm = self.read_map(TRACKER + PENDING, "pending")
        pending = []
        for r in qm["rows"]:
            scratch = self.alloc(24)
            self.put(scratch, r[8:0x20])
            items, nodes = self.walk_set(scratch)
            del self.live[scratch]
            for n, size in nodes:
                own(n, size)
            pending.append((r[0x20:0x34], items))
        out["pending"] = pending
        om = self.read_map(OWNERS, "owners")
        require([r[8:0x1c] for r in om["rows"]] == list(case["owners"]), "owner set unchanged")
        for mp in (pm, nm, am, nn, qm, om):
            if mp["cap"]:
                reach.add(mp["ptr"])
            if mp["table"] is not None:
                reach.add(mp["table"])
        require(set(self.live) == reach, "no leak and no early free: live allocations are exactly the reachable ones")
        require(self.get(NOW, 12) == struct.pack("<III", *case["now_words"]), "now untouched")
        out["pending_growth"] = (qm["mask"], len(case["pending"]), len(pending))
        return out

    def until(self, raw):
        date, secs, nanos = struct.unpack("<III", raw)
        return (date, secs, nanos) if date else None


REACH = frozenset()   # filled in main()
MAX_WORDS = None      # the 12-byte constant at MAX_TIME, read in facts()


def facts(image):
    global MAX_WORDS
    blob = image.blob
    require(digest(blob) == SHA, "wrong target")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rel = image.relative()
    require(rel.get(CALLER_SLOT) == SWEEP, "slot 0x64e7908 is RELATIVE to 0x3be7fc0")
    for slot, target in SLOT_REAL.items():
        require(rel.get(slot) == target, "slot %#x is RELATIVE to %#x" % (slot, target))
    lo, hi = image.fde(CALLER_SITE)
    code = bytes(blob[image.offset(lo):image.offset(hi)])
    insns = {i.address: i for i in md.disasm(code, lo)}
    site = insns.get(CALLER_SITE)
    require(site is not None and site.mnemonic == "call" and site.op_str.startswith("qword ptr [rip + "), "call site")
    require(CALLER_SITE + site.size + int(site.op_str.split("+ ")[1].rstrip("]"), 16) == CALLER_SLOT, "caller slot")
    group = bytes(blob[image.offset(EMPTY_GROUP):image.offset(EMPTY_GROUP) + 16])
    require(group == b"\xff" * 16, "static empty control group")
    MAX_WORDS = struct.unpack_from("<III", blob, image.offset(MAX_TIME))
    require(MAX_WORDS == (packed_date(MAX_DAY), 86399, 999_999_999), "maximum date-time constant")
    six = struct.unpack_from("<d", blob, image.offset(0x458e08))[0]
    require(six == 6.0, "duration literal 6.0 at 0x458e08")
    return dict(target_sha256=SHA, caller=dict(site=hex(CALLER_SITE), fde=hex(lo), slot=hex(CALLER_SLOT)),
                slots_executed={hex(s): hex(t) for s, t in SLOT_REAL.items()},
                max_time=dict(address=hex(MAX_TIME), words=list(MAX_WORDS)), duration_literal=six)


def reach(image):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    funcs, todo = {}, [SWEEP, SET_INSERT, HASH] + list(SLOT_REAL.values())
    while todo:
        f = todo.pop()
        if f in funcs or f in (0x63f0a50, 0x3935f50, 0x3933940):   # unwinder import; landing-pad-only drops
            continue
        lo, hi = image.exact_fde(f)
        body = bytes(image.blob[image.offset(lo):image.offset(hi)])
        insns = list(md.disasm(body, lo))
        require(sum(i.size for i in insns) == len(body), "disassembly covers %#x" % lo)
        funcs[f] = (hi, body, insns)
        for i in insns:
            if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x"):
                t = int(i.op_str, 16)
                if not lo <= t < hi:
                    todo.append(t)
    return funcs


def key(rng):
    return bytes(rng.randrange(256) for _ in range(20))


def make_case(rng, idx):
    day = rng.choice([719163, 739000, 739001, 1, MAX_DAY, MAX_DAY - 1, rng.randrange(1, MAX_DAY)])
    sec = rng.choice([0, 1, 59, 86393, 86394, 86399, rng.randrange(86400)])
    nanos = rng.choice([0, 1, 999_999_999, 1_000_000_000, 1_999_999_999, rng.randrange(10**9)])
    if nanos >= 10**9 and sec % 60 != 59:     # keep `now` a valid chrono time (leap nanos only at second 59)
        sec = sec - sec % 60 + 59
    now_words = (packed_date(day), sec, nanos)
    agents = [key(rng) for _ in range(rng.randrange(1, 16))]
    users = [key(rng) for _ in range(rng.randrange(1, 7))]
    owners = rng.sample(users + [key(rng) for _ in range(3)], rng.randrange(0, len(users) + 3))
    if idx % 9 == 4:
        owners = owners[:1]

    def until():
        r = rng.random()
        if r < 0.25:
            return None
        if r < 0.45:
            return now_words
        if r < 0.7:
            w = rng.randrange(3)
            t = list(now_words)
            t[w] = (t[w] + rng.choice([1, -1])) & 0xFFFFFFFF
            return tuple(t) if t[0] else now_words
        if r < 0.75:
            return (rng.choice([0x80000010, 0xFFFFE01F, 0x7FFFE01F]), rng.randrange(86400), 0)
        return (packed_date(rng.randrange(1, MAX_DAY)), rng.randrange(86400), rng.randrange(2 * 10**9))

    pool = list(agents)
    rng.shuffle(pool)
    primary_users = rng.sample(users, rng.randrange(0, len(users) + 1))
    primary = [(u, pool.pop() if pool else key(rng), until()) for u in primary_users]
    named = []
    for u in rng.sample(users, rng.randrange(0, len(users) + 1)):
        rows = []
        for _ in range(rng.choice([0, 1, 1, 2, 3, 5])):
            name = bytes(rng.choice(b"abcxyz") for _ in range(rng.randrange(0, 6)))
            rows.append((name, pool.pop() if pool else key(rng), until()))
        named.append((u, rows))
    links = [(a, u) for u, a, _ in primary] + [(a, u) for u, rows in named for _, a, _ in rows]
    links += [(key(rng), rng.choice(users)) for _ in range(rng.randrange(0, 4))]   # links with no forward row
    rng.shuffle(links)
    clock = (rng.choice([day, 719163, 719164, 719165, rng.randrange(719163, 800000)]), rng.randrange(86400),
             rng.randrange(10**9))
    floor = floor_of(clock)
    nonces = []
    for k in rng.sample(agents + [key(rng)], rng.randrange(0, min(len(agents) + 1, 8))):
        cap = rng.choice([0, 1, 3, 4, 7])
        n = rng.randrange(cap + 1)
        vals = sorted(rng.choice([floor - 1, floor, floor + 1, max(floor - 5000, 0), floor + 5000,
                                  rng.randrange(1 << 50)]) for _ in range(n))
        vals = [v for v in sorted(set(v for v in vals if v >= 0))]
        nonces.append((k, cap, rng.randrange(cap) if cap else 0, vals))
    t6 = after_six(day, sec, nanos)
    pending = []
    for o in rng.sample(users + [key(rng)], rng.randrange(0, min(4, len(users) + 2))):
        rows = [(rng.choice(agents), rng.choice([t6 or now_words, now_words, until() or now_words]))
                for _ in range(rng.randrange(0, 4 if idx % 6 else 20))]
        pending.append((o, rows))
    hashers = {k: (rng.randrange(1 << 64), rng.randrange(1 << 64)) for k in LAYOUT}
    return dict(now=(day, sec, nanos), now_words=now_words, owners=owners, primary=primary, named=named,
                a2u=links, nonces=nonces, pending=pending, clock=clock, floor=floor, hashers=hashers,
                spare=rng.choice([0, 0, 1, 4]), extra_spare=rng.choice([0, 0, 2]),
                pending_spare=rng.choice([0, 0, 0, 3]), alloc_empty_table=rng.random() < 0.2)


def fixed_cases():
    """Hand-written edges: empty tracker; deadline at the last date (maximum fallback); leap-second time."""
    k = [bytes([i]) * 20 for i in range(1, 9)]
    out = []
    for day, sec, nanos in ((719163, 0, 0), (MAX_DAY, 86399, 999_999_999), (739000, 86399, 1_500_000_000),
                            (MAX_DAY, 86393, 5)):
        w = (packed_date(day), sec, nanos)
        base = dict(now=(day, sec, nanos), now_words=w, hashers={n: (3, 4) for n in LAYOUT}, spare=0, extra_spare=0,
                    pending_spare=0, alloc_empty_table=False, clock=(719165, 0, 0), floor=floor_of((719165, 0, 0)))
        out.append(dict(base, owners=[], primary=[], named=[], a2u=[], nonces=[], pending=[]))
        out.append(dict(base, owners=[k[0]], primary=[(k[0], k[1], w), (k[2], k[3], None)],
                        named=[(k[0], [(b"a", k[4], w), (b"b", k[5], None)]), (k[2], [])],
                        a2u=[(k[1], k[0]), (k[3], k[2]), (k[4], k[0]), (k[5], k[0]), (k[6], k[7])],
                        nonces=[(k[1], 3, 2, [1, 172_800_000 * 2]), (k[6], 1, 0, [0])],
                        pending=[(k[7], [(k[6], w)])]))
    return out


def got_view(got):
    return dict(primary=list(got["primary"]), named=[(o, list(r)) for o, r in got["named"]],
                pending=[(o, [(k, tuple(t)) for k, t in rows]) for o, rows in got["pending"]],
                nonces=[(k, c, h, list(v)) for k, c, h, v in got["nonces"]])


def model_view(case, variant=None):
    e = model(case, variant)
    return dict(primary=list(e["primary"]), named=[(o, list(r)) for o, r in e["named"]],
                pending=[(o, [(k, tuple(t)) for k, t in rows]) for o, rows in e["pending"]],
                nonces=[(k, c, h, list(v)) for k, c, h, v in e["nonces"]])


def stats_of(case, got):
    e = model(case)
    now = time_key(case["now_words"])
    rows = [(o, u) for o, _, u in case["primary"]] + [(o, u) for o, r in case["named"] for _, _, u in r]
    return {
        "primary_removed": len(case["primary"]) - len(got["primary"]),
        "named_rows_removed": sum(len(r) for _, r in case["named"]) - sum(len(r) for _, r in got["named"]),
        "named_owners_dropped": len(case["named"]) - len(got["named"]),
        "rows_until_equal_now": sum(1 for _, u in rows if u is not None and time_key(u) == now),
        "rows_absent_owner": sum(1 for o, _ in rows if o not in set(case["owners"])),
        "links_scheduled": len(e["pairs"]),
        "pending_owners_added": len(got["pending"]) - len(case["pending"]),
        "deadline_max_fallback": int(bool(e["pairs"]) and after_six(*case["now"]) is None),
        "deadline_crosses_midnight": int(bool(e["pairs"]) and case["now"][1] >= 86394),
        "deadline_from_leap_second": int(bool(e["pairs"]) and case["now"][2] >= 10**9),
        "nonce_values_pruned": sum(len(v) for *_, v in case["nonces"]) - sum(len(v) for *_, v in got["nonces"]),
        "nonce_rows_dropped": len(case["nonces"]) - len(got["nonces"]),
        "nonce_value_equal_floor": sum(1 for *_, v in case["nonces"] for x in v if x == case["floor"]),
    }


MUTANTS = {   # one-byte target patches; each must change some result
    0x3d97b41: (0x9c, 0x9f, "primary expiry: date setl -> setg"),
    0x3d97b6a: (0x76, 0x72, "primary expiry: nanos jbe -> jb (equal is expired)"),
    0x3d97b34: (0x75, 0x74, "primary: owner-set result inverted"),
    0x3da7d8d: (0x85, 0x84, "named: owner-set result inverted"),
    0x3da7e2a: (0x76, 0x72, "named expiry: nanos jbe -> jb"),
    0x3be8344: (0x00, 0x01, "deadline nanos scale 10^9 -> 10^9 + 1"),
}


def run_safe(h, case):
    try:
        return h.run(case)
    except (Halt, SystemExit, Panicked, KeyError, IndexError, ValueError) as e:
        return dict(error=str(e)[:120])


def tsv_line(i, case, got):
    hx = lambda b: b.hex()
    w = lambda t: "-" if t is None else "%d.%d.%d" % (signed32(t[0]), t[1], t[2])
    prim = lambda rows: ",".join("%s/%s/%s" % (hx(o), hx(a), w(u)) for o, a, u in rows) or "-"
    named = lambda rows: ";".join(hx(o) + ":" + ",".join("%s/%s/%s" % (hx(n) or "_", hx(a), w(u)) for n, a, u in r)
                                  for o, r in rows) or "-"
    a2u = lambda rows: ",".join(hx(a) + "/" + hx(u) for a, u in rows) or "-"
    non = lambda rows: ",".join(hx(k) + "/" + (".".join(map(str, v)) or "-") for k, _, _, v in rows) or "-"
    pend = lambda rows: ";".join(hx(o) + ":" + ",".join(hx(k) + "/" + w(t) for k, t in sorted(
        set(r), key=lambda x: (x[0], time_key(x[1])))) for o, r in rows) or "-"
    clock = (packed_date(case["clock"][0]), case["clock"][1], case["clock"][2])
    return "\t".join([str(i), "%d.%d.%d" % case["now"], w(clock), ",".join(hx(o) for o in case["owners"]) or "-",
                      prim(case["primary"]), named(case["named"]), a2u(case["a2u"]), non(case["nonces"]),
                      pend(case["pending"]), prim(got["primary"]), named(got["named"]), non(got["nonces"]),
                      pend(got["pending"])])


EXPECTED_OFFLINE_LOG_EXACT = ["functions 40, instructions executed 3922/6947; not executed: ['0x392ffe0', '0x3ddcee0', '0x3edbd80', '0x43bbe90', '0x63efe40']", '  0x15ed960..0x15edb81   545 B   48/ 140', '  0x16290d0..0x16292fc   556 B   98/ 145', '  0x162a9a0..0x162ab02   354 B   49/  87', '  0x34bd400..0x34bdd9a  2458 B  184/ 539', '  0x34bdda0..0x34be763  2499 B  190/ 538', '  0x34d4d40..0x34d579e  2654 B  284/ 564', '  0x370cdc0..0x370cedd   285 B   61/  68', '  0x370e9c0..0x370ead5   277 B   60/  67', '  0x3710f00..0x371102b   299 B   64/  71', '  0x3900b00..0x3900c4f   335 B   75/  89', '  0x3900d60..0x3900ee5   389 B  104/ 106', '  0x39052e0..0x390568a   938 B  150/ 225', '  0x39094e0..0x390988a   938 B  150/ 225', '  0x392ffe0..0x3930331   849 B    0/ 209', '  0x3be7fc0..0x3be8654  1684 B  279/ 322', '  0x3d3a760..0x3d3a92b   459 B  101/ 116', '  0x3d83c80..0x3d83cf8   120 B   41/  42', '  0x3d97260..0x3d973ce   366 B   91/ 104', '  0x3d973d0..0x3d97647   631 B  147/ 153', '  0x3d97890..0x3d97a86   502 B  124/ 142', '  0x3d97a90..0x3d97f81  1265 B  227/ 291', '  0x3da7d60..0x3da8138   984 B  225/ 259', '  0x3ddcee0..0x3ddcffe   286 B    0/  79', '  0x3ddd030..0x3ddd0d2   162 B   36/  44', '  0x3ec7f10..0x3ec8316  1030 B  200/ 248', '  0x3ed2380..0x3ed24a2   290 B   62/  76', '  0x3ed3100..0x3ed33e9   745 B   96/ 180', '  0x3ed33f0..0x3ed36c9   729 B   98/ 178', '  0x3ed36d0..0x3ed39b9   745 B   96/ 180', '  0x3ed39c0..0x3ed3ca9   745 B   23/ 181', '  0x3edbd80..0x3edc1bc  1084 B    0/ 251', '  0x3ee2470..0x3ee2c11  1953 B  158/ 455', '  0x3ee64f0..0x3ee661c   300 B   62/  76', '  0x43bbe90..0x43bbef4   100 B    0/  27', '  0x43bc600..0x43bc664   100 B   24/  27', '  0x43bd550..0x43bd639   233 B   54/  74', '  0x45927a0..0x4592977   471 B   57/ 141', '  0x4716520..0x47166c5   421 B  113/ 113', '  0x4717440..0x47175ab   363 B   91/  91', '  0x63efe40..0x63efeb1   113 B    0/  24', 'cases 508, all equal to the model; coverage {"deadline_crosses_midnight": 149, "deadline_from_leap_second": 131, "deadline_max_fallback": 17, "links_scheduled": 2226, "named_owners_dropped": 593, "named_rows_removed": 1148, "nonce_rows_dropped": 690, "nonce_value_equal_floor": 345, "nonce_values_pruned": 352, "pending_owners_added": 691, "primary_removed": 610, "rows_absent_owner": 1507, "rows_until_equal_now": 525}', 'alternative readings refuted (cases): {"absent_owner_kept": 333, "deadline_is_now": 440, "empty_named_owner_kept": 297, "empty_nonce_row_kept": 320, "expired_at_equality": 150, "nonce_floor_inclusive": 231, "pairs_by_owner_only": 144, "pairs_in_link_order": 135, "pending_replaced": 210, "unsigned_date": 41}', 'mutants killed: 6/6', 'vectors src/node115-agent-erase-state/tests/sweep_vectors.tsv sha256 8d83cd84c861135ac671761c232da2549f6b5c24e53a5b17742eafdad13d2058', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    write = "--write" in sys.argv
    image = load_image()
    global REACH
    record = facts(image)
    funcs = reach(image)
    REACH = frozenset(funcs)
    h = Harness(image)
    rng = random.Random(3914_0006)
    count = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 500
    cases = fixed_cases() + [make_case(rng, i) for i in range(count)]
    results = []
    lines = ["# RE-001-i3914-l1-shared-agent-sweep-exec: #115 0x3be7fc0 results (verify.py --write)",
             "# id\tnow day.sec.nanos\texchange clock words\towner set\tprimary in\tnamed in\tagent_to_user"
             "\tnonces in\tpending in\tprimary out\tnamed out\tnonces out\tpending out"]
    totals = {}
    for i, case in enumerate(cases):
        got = h.run(case)
        require("panic" not in got, "case %d: no panic (%s)" % (i, got.get("panic")))
        if got_view(got) != model_view(case):
            gv, mv = got_view(got), model_view(case)
            print("case", i, [k for k in gv if gv[k] != mv[k]])
            print(" got", gv)
            print(" exp", mv)
            raise SystemExit("FAIL: case %d: target result equals the model" % i)
        for k, v in stats_of(case, got).items():
            totals[k] = totals.get(k, 0) + v
        results.append(got)
        lines.append(tsv_line(i, case, got))
    executed = {}
    for f, (hi, body, insns) in sorted(funcs.items()):
        seen = sum(1 for ins in insns if ins.address in h.m.seen)
        executed[hex(f)] = dict(end=hex(hi), size=hi - f, body_sha256=digest(body), instructions=len(insns),
                                executed=seen)
    unrun = [f for f, v in executed.items() if not v["executed"]]
    refuted = {}
    for name in VARIANTS:
        refuted[name] = sum(1 for case, got in zip(cases, results) if got_view(got) != model_view(case, name))
        require(refuted[name] > 0, "alternative reading refuted: " + name)
    killed = {}
    for va, (old, new, what) in MUTANTS.items():
        require(image.blob[image.offset(va)] == old, "mutant site byte %#x" % va)
        hm = Harness(image, {va: new})
        first = None
        for i, case in enumerate(cases):
            got = run_safe(hm, case)
            if "error" in got or "panic" in got or got_view(got) != model_view(case):
                first = i
                break
        require(first is not None, "mutant %#x killed" % va)
        killed[hex(va)] = dict(patch="%02x->%02x" % (old, new), meaning=what, first_case=first)
    tsv = "\n".join(lines) + "\n"
    record.update(functions=executed, not_executed=unrun, cases=len(cases), coverage=totals,
                  refuted_readings=refuted, readings=dict(VARIANTS), mutants=killed,
                  vectors=dict(path=str(VECTORS.relative_to(ROOT)), sha256=digest(tsv.encode())), steps=h.m.steps)
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if write:
        (HERE / "records.json").write_text(text)
        VECTORS.write_text(tsv)
    elif count == 500:
        require((HERE / "records.json").read_text() == text, "records.json matches (rerun with --write)")
        require(VECTORS.read_text() == tsv, "vector file matches (rerun with --write)")
    total = sum(v["instructions"] for v in executed.values())
    ran = sum(v["executed"] for v in executed.values())
    print("functions %d, instructions executed %d/%d; not executed: %s" % (len(executed), ran, total, unrun))
    for f, v in executed.items():
        print("  %s..%s %5d B %4d/%4d" % (f, v["end"], v["size"], v["executed"], v["instructions"]))
    print("cases %d, all equal to the model; coverage %s" % (len(cases), json.dumps(totals, sort_keys=True)))
    print("alternative readings refuted (cases): %s" % json.dumps(refuted, sort_keys=True))
    print("mutants killed: %d/%d" % (len(killed), len(MUTANTS)))
    print("vectors %s sha256 %s" % (VECTORS.relative_to(ROOT), digest(tsv.encode())))
    print("OK")


if __name__ == "__main__":
    main()
