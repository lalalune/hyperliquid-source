"""RE-001 #3914: node #115 named-agent approval write 0x3be7200 executed end to end on target bytes.

The node binary is never executed. tools/x86_115.py interprets the target's own instructions from the pinned ELF.
Executed for real: 0x3be7200 and every function it reaches by direct call or through the RELATIVE slots in SLOT_REAL
(agent_to_user lookup and insert with growth, named-map lookup and insert with growth, the ExtraAgent Vec growth,
the chrono time arithmetic behind the six-second deadline, the BTreeSet insert, the pending-map insert with growth
and the drop of the replaced set), plus the target's own BTreeSet insert 0x3900d60 used to build the input sets.
The Once at 0x64f01d8 on the limit path is hooked (slot 0x64df9f0); see ONCE. Hooks: the allocator (malloc, sdallocx, realloc), memcpy, memmove,
memset, memcmp/bcmp, the Once call and the panic slots.

    python3 -B research/work-items/RE-001-i3914-l1-shared-agent-named-approve-exec/verify.py [--write]

--write regenerates records.json and src/node115-agent-erase-state/tests/named_vectors.tsv.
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
from x86_115 import R8, R9, RAX, RCX, RDI, RDX, RSI, HEAP_BASE, Halt, Machine, load_image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M64 = (1 << 64) - 1

APPROVE = 0x3be7200         # named approval (RDI status out, RSI tracker, RDX owner, RCX now, R8 ExtraAgent, R9 bonus)
SET_INSERT = 0x3900d60      # BTreeSet<([u8; 20], time)> insert, used to build inputs (also called by the write)
HASH = 0x4717440            # SipHash-1-3 of a 20-byte key with (k0, k1)
SLOT_REAL = {}              # RELATIVE slots whose targets run as target code; filled from the reach scan
CHRONO = {                  # slots called by the write itself for the deadline
    0x64e0f70: 0x15ed960,   # chrono: f64 seconds (6.0 at 0x458e08) to a duration
    0x64e0f78: 0x162a9a0,   # chrono: NaiveTime overflowing add
    0x64e0aa0: 0x16290d0,   # chrono: NaiveDate add days
}
SLOTS = {
    0x64df480: "malloc", 0x64df4a0: "sdallocx", 0x64df508: "memcpy", 0x64df568: "memmove",
    0x64df750: "memset", 0x64dfb50: "memcmp", 0x64df9f8: "bcmp", 0x64df490: "handle_alloc_error",
    0x64df4c0: "panic_in_cleanup", 0x64df588: "realloc", 0x64df580: "rallocx", 0x64df590: "mallocx",
    0x64df498: "raw_vec_error", 0x64df520: "panic_const", 0x64df570: "panic_570", 0x64df620: "panic_bounds",
    0x64df6d0: "panic_6d0", 0x64df6d8: "panic_6d8", 0x64df730: "panic_730", 0x64df770: "panic_770",
    0x64df830: "panic_830", 0x64df848: "panic_sub", 0x64df6b8: "panic", 0x64df5d0: "panic_5d0", 0x64df9f0: "once_call",
}
NOT_REAL = (0x63f0a50, 0x3935f50, 0x3933940)   # unwinder import; landing-pad-only drops
EMPTY_GROUP = 0x450150      # static 16 x 0xFF control group of an unallocated table
MAX_TIME = 0x4679d0         # 12-byte maximum date-time used when the deadline overflows

TRACKER = HEAP_BASE + 0x1000
OWNER = HEAP_BASE + 0x1400
NOW = HEAP_BASE + 0x1500
AGENT = HEAP_BASE + 0x1580
ONCE = 0x64f01d8            # Once state (.data, initial 3) read on the limit path; 0 once it has run
UNLIMITED = (0x7c936d, 0x7c9381, 0x7c9395)   # 20-byte owners compared at 0x3be761e..0x3be76ac
STATUS = HEAP_BASE + 0x1700
KEYBUF = HEAP_BASE + 0x1600
ARENA = HEAP_BASE + 0x10000
ARENA_END = HEAP_BASE + 0x3F0000
HOOK_BASE = 0xC0DE0000
VECTORS = ROOT / "src/node115-agent-erase-state/tests/named_vectors.tsv"

NAMED, A2U, PENDING, TRACKER_SIZE = 0x48, 0x90, 0x120, 0x168
LAYOUT = {  # name: (stride, hash offset, key offset); same layouts as the sweep packet
    "named": (0x38, 0x18, 0x20),     # (Vec<ExtraAgent> cap/ptr/len, hash, owner); ExtraAgent = 0x38 bytes
    "a2u": (0x30, 0x00, 0x08),       # (hash, agent, user)
    "pending": (0x38, 0x00, 0x20),   # (hash, BTreeSet root/height/len, owner)
}
EXTRA = 0x38                # ExtraAgent: name String (cap, ptr, len), valid_until at +0x18, agent at +0x24
NODE_LEN, NODE_EDGES, LEAF_SIZE, INTERNAL_SIZE = 0x16a, 0x170, 0x170, 0x1d0   # BTreeSet<([u8; 20], time)> nodes
FILL = 0x5A                 # sentinel for the tracker bytes outside the three maps the write uses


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
    """Six seconds later, a leap second consumed, None past the last date."""
    total = sec + 6
    nanos = nanos - 10**9 if nanos >= 10**9 else nanos
    day += total // 86400
    if day > MAX_DAY:
        return None
    return (packed_date(day), total % 86400, nanos)


VARIANTS = {   # alternative readings; each must be refuted by at least one target run
    "name_bounds_0_16": "names of 0 to 16 bytes are accepted",
    "name_bounds_1_17": "names of 1 to 17 bytes are accepted",
    "bound_checked_first": "a bound agent is refused (0x59) before the name length is checked",
    "replace_appends": "a row with the same name is not replaced; the new row is appended",
    "replace_no_schedule": "replacing a named row does not schedule the displaced agent",
    "binding_not_added": "the new agent is not recorded in agent_to_user",
    "limit_inclusive": "an owner may hold limit + 1 rows (refused only above the limit)",
    "limit_bonus_plus_3": "the limit is bonus + 3",
    "unlimited_ignored": "the three unlimited owners are limited like any other",
    "pending_extended": "the owner's pending set is extended, not replaced",
    "deadline_is_now": "the deadline is the write time itself",
}
ZERO = bytes(20)
UNLIMITED_OWNERS = ()   # read from the target in facts()


def limit_of(bonus, variant=None):
    if variant == "limit_bonus_plus_3":
        return min(bonus + 3, M64)
    return min(2 * bonus + 3, M64)


def model(case, variant=None):
    """Expected (status, limit, named, a2u, pending) after 0x3be7200, from the README reading (independent)."""
    owner, name, agent, until, bonus = case["owner"], case["name"], case["agent"], case["until"], case["bonus"]
    named = [(o, list(rows)) for o, rows in case["named"]]
    a2u = list(case["a2u"])
    pending = [(o, list(rows)) for o, rows in case["pending"]]

    def out(status, extra=None):
        return dict(status=status, limit=extra, named=named, a2u=a2u, pending=normal(pending))
    lo, hi = {"name_bounds_0_16": (0, 16), "name_bounds_1_17": (1, 17)}.get(variant, (1, 16))
    bound = any(a == agent for a, _ in a2u)
    if variant == "bound_checked_first" and bound:
        return out(0x59)
    if not lo <= len(name) <= hi:
        return out(0x56)
    if bound:
        return out(0x59)
    entry = next((r for r in named if r[0] == owner), None)
    if entry is None:
        entry = (owner, [])
        named.append(entry)
    rows = entry[1]
    hit = next((i for i, r in enumerate(rows) if r[0] == name), None)
    displaced = None
    if hit is not None and variant != "replace_appends":
        displaced = rows[hit][1]
        rows[hit] = (name, agent, until)
        if variant == "replace_no_schedule":
            displaced = None
    else:
        cap = limit_of(bonus, variant)
        full = len(rows) > cap if variant == "limit_inclusive" else len(rows) >= cap
        if full and (owner not in UNLIMITED_OWNERS or variant == "unlimited_ignored"):
            return out(0x5a, cap)
        rows.append((name, agent, until))
    if displaced is not None:
        deadline = after_six(*case["now"]) or MAX_WORDS
        if variant == "deadline_is_now":
            deadline = tuple(case["now_words"])
        prow = next((r for r in pending if r[0] == owner), None)
        if prow is None:
            pending.append((owner, [(displaced, deadline)]))
        elif variant == "pending_extended":
            prow[1].append((displaced, deadline))
        else:
            prow[1][:] = [(displaced, deadline)]
    if variant != "binding_not_added":
        a2u.append((agent, owner))
    return out(0x1a2)


def normal(pending):
    return [(o, sorted(set(r), key=lambda x: (x[0], time_key(x[1])))) for o, r in pending]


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
        n = m.regs[RDX]
        a, b = (m.memory.bytes_at(m.regs[RDI], n), m.memory.bytes_at(m.regs[RSI], n)) if n else (b"", b"")
        r = 0
        for x, y in zip(a, b):
            if x != y:
                r = x - y
                break
        m.regs[RAX] = r & M64
        self.bcmps += 1

    h_bcmp = h_memcmp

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

    def build_map(self, base, kind, rows, keys, spare=0, alloc_empty=False):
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
        if n == 0 and not alloc_empty:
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
        require(n <= cap, "%s: len within capacity" % kind)
        require((k0, k1) == tuple(self.case["hashers"][kind]), "%s hasher kept" % kind)
        rows = [self.get(ptr + i * stride, stride) for i in range(n)]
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
        else:
            require(ctrl == EMPTY_GROUP and n == 0, "%s: unallocated table is the static group" % kind)
        require(len(found) == n, "%s: every entry indexed" % kind)
        for row in rows:
            h = int.from_bytes(row[hoff:hoff + 8], "little")
            require(h == sip13(k0, k1, row[koff:koff + 20]), "%s: stored hash" % kind)
        return dict(cap=cap, ptr=ptr, ctrl=ctrl, mask=mask, growth=growth, rows=rows,
                    table=(ctrl - ((8 * (mask + 1) + 15) & ~15)) if mask else None)

    # run -------------------------------------------------------------------------------------------
    def put_until(self, until):
        return struct.pack("<III", *until) if until else bytes(12)

    def h_once_call(self, m):
        require((m.regs[RDI], m.regs[RSI]) == (ONCE, 1), "Once::call on 0x64f01d8 with ignore_poison = 1")
        self.once_calls += 1

    def run(self, case):
        m = self.m
        m.memory.reset()
        self.case = case
        self.arena, self.live, self.frees, self.bcmps, self.once_calls = ARENA, {}, [], 0, 0
        m.memory.statics[ONCE] = case["once_state"]
        self.put(TRACKER, bytes([FILL]) * TRACKER_SIZE)
        self.put(NOW, struct.pack("<III", *case["now_words"]))
        self.put(OWNER, case["owner"])
        name = case["name"]
        ncap = len(name) + case["name_slack"]
        nptr = self.alloc(ncap) if ncap else 1
        if name:
            self.put(nptr, name)
        self.put(AGENT, struct.pack("<QQQ", ncap, nptr, len(name)) + self.put_until(case["until"]) + case["agent"])
        self.put(STATUS, b"\xAA" * 16)
        bodies = []
        for owner, rows in case["named"]:
            cap = len(rows) + case["extra_spare"]
            buf = self.alloc(cap * EXTRA) if cap else 8
            for i, (rname, agent, until) in enumerate(rows):
                rcap = len(rname) + (1 if rname and i % 2 else 0)
                rptr = self.alloc(rcap) if rcap else 1
                if rname:
                    self.put(rptr, rname)
                self.put(buf + i * EXTRA, struct.pack("<QQQ", rcap, rptr, len(rname)) + self.put_until(until) + agent)
            bodies.append(struct.pack("<QQQ", cap, buf, len(rows)) + bytes(0x20))
        self.build_map(TRACKER + NAMED, "named", bodies, [o for o, _ in case["named"]], case["spare"],
                       case["alloc_empty_table"])
        self.build_map(TRACKER + A2U, "a2u", [bytes(0x1c) + u for _, u in case["a2u"]], [a for a, _ in case["a2u"]],
                       case["a2u_spare"])
        bodies = []
        for owner, rows in case["pending"]:
            scratch = self.alloc(24)
            self.build_set(scratch, rows)
            bodies.append(bytes(8) + self.get(scratch, 24) + bytes(0x18))
            del self.live[scratch]
        self.build_map(TRACKER + PENDING, "pending", bodies, [o for o, _ in case["pending"]], case["pending_spare"])

        def outside():
            return self.get(TRACKER, NAMED) + self.get(TRACKER + PENDING + 0x48, TRACKER_SIZE - PENDING - 0x48)
        before = outside()
        self.frees = []
        try:
            self.call(APPROVE, {RDI: STATUS, RSI: TRACKER, RDX: OWNER, RCX: NOW, R8: AGENT, R9: case["bonus"]})
        except Panicked as p:
            return dict(panic=list(map(str, p.args[0])))
        require(outside() == before, "tracker bytes outside the named, agent_to_user and pending maps unchanged")
        require(self.get(NOW, 12) == struct.pack("<III", *case["now_words"]), "now untouched")
        require(self.get(OWNER, 20) == case["owner"], "owner untouched")
        reach = set()

        def own(ptr, size):
            require(self.live.get(ptr) == size, "live allocation %#x of %d bytes" % (ptr, size))
            reach.add(ptr)

        status = self.rd(STATUS, 2)
        out = {"status": status, "limit": self.rd(STATUS + 8) if status == 0x5a else None}
        require(self.get(STATUS + 2, 6) == b"\xAA" * 6, "status padding untouched")
        if status != 0x5a:
            require(self.get(STATUS + 8, 8) == b"\xAA" * 8, "limit word written only with 0x5a")
        nm = self.read_map(TRACKER + NAMED, "named")
        named = []
        for r in nm["rows"]:
            cap, buf, n = struct.unpack_from("<QQQ", r)
            if cap:
                own(buf, cap * EXTRA)
            else:
                require(buf == 8 and n == 0, "empty Vec<ExtraAgent> is (0, dangling 8, 0)")
            rows = []
            for i in range(n):
                e = self.get(buf + i * EXTRA, EXTRA)
                rcap, rptr, rlen = struct.unpack_from("<QQQ", e)
                if rcap:
                    own(rptr, rcap)
                rows.append((self.get(rptr, rlen) if rlen else b"", e[0x24:0x38], self.until(e[0x18:0x24])))
            named.append((r[0x20:0x34], rows))
        out["named"] = named
        am = self.read_map(TRACKER + A2U, "a2u")
        out["a2u"] = [(r[8:0x1c], r[0x1c:0x30]) for r in am["rows"]]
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
        for mp in (nm, am, qm):
            if mp["cap"]:
                reach.add(mp["ptr"])
            if mp["table"] is not None:
                reach.add(mp["table"])
        require(set(self.live) == reach, "no leak and no early free: live allocations are exactly the reachable ones")
        require(ncap == 0 or (nptr in self.live) == (status == 0x1a2), "argument name kept exactly when accepted")
        out["freed"] = sorted(self.frees)
        out["masks"] = (nm["mask"], am["mask"], qm["mask"])
        out["once_calls"] = self.once_calls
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
    lo, hi = image.exact_fde(APPROVE)
    require((lo, hi) == (APPROVE, 0x3be7996), "FDE of 0x3be7200 is 0x3be7200..0x3be7996")
    require(blob[image.offset(ONCE):image.offset(ONCE) + 4] == b"\x03\0\0\0", "Once state at 0x64f01d8 starts at 3")
    global UNLIMITED_OWNERS
    unlimited = [bytes(blob[image.offset(a):image.offset(a) + 20]) for a in UNLIMITED]
    UNLIMITED_OWNERS = tuple(unlimited)
    group = bytes(blob[image.offset(EMPTY_GROUP):image.offset(EMPTY_GROUP) + 16])
    require(group == b"\xff" * 16, "static empty control group")
    MAX_WORDS = struct.unpack_from("<III", blob, image.offset(MAX_TIME))
    require(MAX_WORDS == (packed_date(MAX_DAY), 86399, 999_999_999), "maximum date-time constant")
    six = struct.unpack_from("<d", blob, image.offset(0x458e08))[0]
    require(six == 6.0, "duration literal 6.0 at 0x458e08")
    return dict(target_sha256=SHA, approve=dict(entry=hex(lo), end=hex(hi)), unlimited=[u.hex() for u in unlimited],
                max_time=dict(address=hex(MAX_TIME), words=list(MAX_WORDS)), duration_literal=six)


def reach(image):
    """Functions reachable by direct call/jmp and through RELATIVE slots; hooked slots stay hooked."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rel = image.relative()
    funcs, todo, slots = {}, [APPROVE, SET_INSERT, HASH], {}
    while todo:
        f = todo.pop()
        if f in funcs or f in NOT_REAL:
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
            elif "[rip + " in i.op_str and i.mnemonic in ("call", "mov", "jmp"):
                slot = i.address + i.size + int(i.op_str.split("[rip + ")[1].split("]")[0], 16)
                if slot in SLOTS or slot not in rel:
                    continue
                if i.mnemonic == "mov" and not 0x64df000 <= slot < 0x64f0000:
                    continue
                slots[slot] = rel[slot]
                todo.append(rel[slot])
    return funcs, slots


def key(rng):
    return bytes(rng.randrange(256) for _ in range(20))


BONUSES = [0, 0, 1, 2, 10, 80, 2**62, 2**63 - 1, 2**63, M64]


def make_case(rng, idx):
    day = rng.choice([719163, 739000, 739001, 1, MAX_DAY, MAX_DAY - 1, rng.randrange(1, MAX_DAY)])
    sec = rng.choice([0, 1, 59, 86393, 86394, 86399, rng.randrange(86400)])
    nanos = rng.choice([0, 1, 999_999_999, 1_000_000_000, 1_999_999_999, rng.randrange(10**9)])
    if nanos >= 10**9 and sec % 60 != 59:     # keep `now` a valid chrono time (leap nanos only at second 59)
        sec = sec - sec % 60 + 59
    now_words = (packed_date(day), sec, nanos)
    users = [key(rng) for _ in range(rng.randrange(1, 9 if idx % 5 else 16))]
    if idx % 7 == 3:
        users.append(rng.choice(UNLIMITED_OWNERS))
    alphabet = b"ab" if idx % 3 == 0 else b"abcxyz"

    def until():
        r = rng.random()
        if r < 0.3:
            return None
        if r < 0.45:
            return now_words
        return (packed_date(rng.randrange(1, MAX_DAY)), rng.randrange(86400), rng.randrange(2 * 10**9))

    def rname():
        return bytes(rng.choice(alphabet) for _ in range(rng.choice([1, 1, 2, 3, rng.randrange(1, 17)])))

    named = []
    for u in rng.sample(users, rng.randrange(0, len(users) + 1)):
        n = rng.choice([0, 1, 2, 3, 3, 4, 5, 6, 7, 9])
        rows = []
        for _ in range(n):
            nm = rname()
            if any(nm == r[0] for r in rows):        # decoded named lists hold distinct names
                continue
            rows.append((nm, key(rng), until()))
        named.append((u, rows))
    a2u = [(a, u) for u, rows in named for _, a, _ in rows if rng.random() < 0.9]
    a2u += [(key(rng), rng.choice(users)) for _ in range(rng.randrange(0, 4))]
    rng.shuffle(a2u)
    r = rng.random()
    owner = rng.choice(named)[0] if named and r < 0.7 else (rng.choice(users) if r < 0.9 else key(rng))
    rows = next((rs for o, rs in named if o == owner), [])
    r = rng.random()
    if rows and r < 0.35:
        name = rng.choice(rows)[0]                     # same name: replacement
    elif r < 0.45:
        name = bytes(rng.choice(alphabet) for _ in range(rng.choice([0, 16, 17, 18, 40])))   # length bounds
    else:
        name = rname()
    agent = rng.choice(a2u)[0] if a2u and rng.random() < 0.12 else (ZERO if rng.random() < 0.03 else key(rng))
    t6 = after_six(day, sec, nanos)
    pending = []
    pool = users + [owner] * 2 + [key(rng)]
    for o in dict.fromkeys(rng.sample(pool, rng.randrange(0, min(5, len(pool))))):
        prow = [(key(rng), rng.choice([t6 or now_words, now_words, until() or now_words]))
                for _ in range(rng.randrange(0, 4 if idx % 6 else 20))]
        pending.append((o, prow))
    hashers = {k: (rng.randrange(1 << 64), rng.randrange(1 << 64)) for k in LAYOUT}
    return dict(now=(day, sec, nanos), now_words=now_words, owner=owner, name=name, agent=agent, until=until(),
                bonus=rng.choice(BONUSES + [rng.randrange(4)] * 4), named=named, a2u=a2u, pending=pending,
                hashers=hashers, spare=rng.choice([0, 0, 1, 4]), extra_spare=rng.choice([0, 0, 2]),
                a2u_spare=rng.choice([0, 0, 2]), pending_spare=rng.choice([0, 0, 0, 3]),
                alloc_empty_table=rng.random() < 0.2, name_slack=rng.choice([0, 0, 3]),
                once_state=3 if idx % 10 == 7 else 0)


def fixed_cases():
    """Hand-written edges: name lengths 0, 1, 16, 17; bound agent with a bad name; replacement; limit exactly reached
    and one below with bonus 0; each unlimited owner over the limit; the Once still incomplete; maximum and
    leap-second deadlines; growth of the named, agent_to_user and pending tables from 3 to 4 entries."""
    k = [bytes([i]) * 20 for i in range(1, 14)]
    out = []
    for day, sec, nanos in ((719163, 0, 0), (MAX_DAY, 86399, 999_999_999), (739000, 86399, 1_500_000_000),
                            (MAX_DAY, 86393, 5)):
        w = (packed_date(day), sec, nanos)
        base = dict(now=(day, sec, nanos), now_words=w, hashers={n: (3, 4) for n in LAYOUT}, spare=0, a2u_spare=0,
                    extra_spare=0, pending_spare=0, alloc_empty_table=False, until=w, bonus=0, name_slack=0,
                    once_state=0)
        three = [(b"a", k[1], w), (b"b", k[2], None), (b"c", k[3], w)]
        named = [(k[0], three), (k[4], []), (k[5], [(b"a", k[6], None)])]
        links = [(k[1], k[0]), (k[2], k[0]), (k[3], k[0]), (k[6], k[5])]
        pend = [(k[7], [(k[8], w)]), (k[0], [(k[9], w), (k[10], w)]), (k[4], [])]
        for nm in (b"", b"q", b"q" * 16, b"q" * 17):
            out.append(dict(base, owner=k[5], name=nm, agent=k[11], named=named, a2u=links, pending=pend))
        out.append(dict(base, owner=k[5], name=b"", agent=k[1], named=named, a2u=links, pending=pend))
        out.append(dict(base, owner=k[0], name=b"b", agent=k[11], named=named, a2u=links, pending=pend))
        out.append(dict(base, owner=k[0], name=b"d", agent=k[11], named=named, a2u=links, pending=pend))
        out.append(dict(base, owner=k[0], name=b"d", agent=k[11], named=named, a2u=links, pending=pend, once_state=3))
        out.append(dict(base, owner=k[5], name=b"d", agent=k[11], named=named, a2u=links, pending=pend))
        out.append(dict(base, owner=k[12], name=b"d", agent=k[11], named=named, a2u=links, pending=pend))
        for u in UNLIMITED_OWNERS:
            out.append(dict(base, owner=u, name=b"d", agent=k[11], named=named + [(u, three)], a2u=links,
                            pending=pend))
    return out


def view(d):
    return dict(status=d["status"], limit=d["limit"], named=[(o, list(r)) for o, r in d["named"]],
                a2u=list(d["a2u"]), pending=[(o, [(k, tuple(t)) for k, t in rows]) for o, rows in d["pending"]])


def stats_of(case, got):
    e = model(case)
    owner, name = case["owner"], case["name"]
    rows = next((r for o, r in case["named"] if o == owner), None)
    ok = e["status"] == 0x1a2
    replaced = ok and rows is not None and any(r[0] == name for r in rows)
    n = lambda rows: (buckets_for(max(len(rows), 1)) - 1) if rows else 0
    return {
        "accepted": int(ok),
        "status_0x56_name_length": int(e["status"] == 0x56),
        "status_0x59_bound_agent": int(e["status"] == 0x59),
        "status_0x5a_limit": int(e["status"] == 0x5a),
        "replaced_row": int(replaced),
        "appended_row": int(ok and not replaced),
        "new_owner_entry": int(ok and rows is None),
        "appended_at_limit_minus_1": int(ok and not replaced and rows is not None
                                         and len(rows) + 1 == limit_of(case["bonus"])),
        "unlimited_owner_over_limit": int(ok and owner in UNLIMITED_OWNERS and rows is not None
                                          and len(rows) >= limit_of(case["bonus"])),
        "bonus_saturating": int(case["bonus"] >= 2**62),
        "once_called": got["once_calls"],
        "pending_replaced": int(replaced and any(o == owner for o, _ in case["pending"])),
        "pending_added": int(replaced and not any(o == owner for o, _ in case["pending"])),
        "old_set_nodes_freed": sum(1 for s in got["freed"] if s in (LEAF_SIZE, INTERNAL_SIZE)),
        "deadline_max_fallback": int(replaced and after_six(*case["now"]) is None),
        "deadline_crosses_midnight": int(replaced and case["now"][1] >= 86394),
        "deadline_from_leap_second": int(replaced and case["now"][2] >= 10**9),
        "named_table_grew": int(got["masks"][0] != (n(case["named"]) if case["named"] or case["alloc_empty_table"]
                                                    else 0)),
        "a2u_table_grew": int(got["masks"][1] != n(case["a2u"])),
        "pending_table_grew": int(got["masks"][2] != n(case["pending"])),
    }


MUTANTS = {   # one-byte target patches; each must change some result
    0x3be7220: (0x77, 0x73, "name length: ja -> jae (empty name accepted)"),
    0x3be7266: (0x74, 0x75, "agent_to_user hit test inverted"),
    0x3be741a: (0x75, 0x74, "bcmp result inverted"),
    0x3be76b4: (0x83, 0x87, "limit: jae -> ja (limit + 1 rows allowed)"),
    0x3be764c: (0x74, 0x75, "first unlimited owner test inverted"),
    0x3be7612: (0x03, 0x02, "limit 2 * bonus + 3 -> 2 * bonus + 2"),
    0x3be74f8: (0x00, 0x01, "deadline nanos scale 10^9 -> 10^9 + 1"),
}


def run_safe(h, case):
    try:
        return h.run(case)
    except (Halt, SystemExit, Panicked, KeyError, IndexError, ValueError) as e:
        return dict(error=str(e)[:120])


def tsv_line(i, case, got):
    hx = lambda b: b.hex()
    w = lambda t: "-" if t is None else "%d.%d.%d" % (signed32(t[0]), t[1], t[2])
    named = lambda rows: ";".join(hx(o) + ":" + ",".join("%s/%s/%s" % (hx(n) or "_", hx(a), w(u)) for n, a, u in r)
                                  for o, r in rows) or "-"
    a2u = lambda rows: ",".join(hx(a) + "/" + hx(u) for a, u in rows) or "-"
    pend = lambda rows: ";".join(hx(o) + ":" + ",".join(hx(k) + "/" + w(t) for k, t in sorted(
        set(r), key=lambda x: (x[0], time_key(x[1])))) for o, r in rows) or "-"
    return "\t".join([str(i), "%d.%d.%d" % case["now"], hx(case["owner"]), hx(case["name"]) or "_", hx(case["agent"]),
                      w(case["until"]), str(case["bonus"]), named(case["named"]), a2u(case["a2u"]),
                      pend(case["pending"]), "%#x" % got["status"], "-" if got["limit"] is None else str(got["limit"]),
                      named(got["named"]), a2u(got["a2u"]), pend(got["pending"])])


EXPECTED_OFFLINE_LOG_EXACT = ["functions 30, instructions executed 2728/4718; not executed: ['0x1681dc0', '0x3ddc8b0', '0x3ddcee0', '0x3ddd970', '0x43bc3d0', '0x63efe40']", '  0x15ed960..0x15edb81   545 B   48/ 140', '  0x16290d0..0x16292fc   556 B   98/ 145', '  0x162a9a0..0x162ab02   354 B   49/  87', '  0x1681dc0..0x1681dd9    25 B    0/   6', '  0x34bdda0..0x34be763  2499 B  244/ 538', '  0x370cdc0..0x370cedd   285 B   61/  68', '  0x3900d60..0x3900ee5   389 B   79/ 106', '  0x392ffe0..0x3930331   849 B  134/ 209', '  0x3be7200..0x3be7996  1942 B  367/ 398', '  0x3ddc8b0..0x3ddc928   120 B    0/  42', '  0x3ddcee0..0x3ddcffe   286 B    0/  79', '  0x3ddd030..0x3ddd0d2   162 B   36/  44', '  0x3ddd970..0x3ddd9e8   120 B    0/  42', '  0x3ec6620..0x3ec6a1a  1018 B  196/ 246', '  0x3eca790..0x3ecac0b  1147 B  202/ 271', '  0x3eccdb0..0x3ecd1b2  1026 B  196/ 246', '  0x3ede850..0x3edeff1  1953 B  179/ 455', '  0x3edff70..0x3ee0711  1953 B  196/ 456', '  0x3ee2470..0x3ee2c11  1953 B  158/ 455', '  0x3ee6c20..0x3ee6d4c   300 B   62/  76', '  0x3ee6fb0..0x3ee70ec   316 B   68/  78', '  0x43bbe90..0x43bbef4   100 B   24/  27', '  0x43bc3d0..0x43bc434   100 B    0/  27', '  0x43bd550..0x43bd639   233 B   54/  74', '  0x43bd700..0x43bd780   128 B   33/  42', '  0x43bd880..0x43bd90a   138 B   39/  44', '  0x45927a0..0x4592977   471 B   57/ 141', '  0x4716b00..0x4716bd5   213 B   57/  61', '  0x4717440..0x47175ab   363 B   91/  91', '  0x63efe40..0x63efeb1   113 B    0/  24', 'slots executed: 0x64df870->0x1681dc0, 0x64e0aa0->0x16290d0, 0x64e0f70->0x15ed960, 0x64e0f78->0x162a9a0, 0x64e1890->0x63efe40, 0x64e60b0->0x43bbe90, 0x64e62e0->0x3ede850, 0x64e63a8->0x43bbe90, 0x64e63c8->0x43bbe90, 0x64e63d0->0x3ee2470, 0x64e63f8->0x43bc3d0, 0x64e6400->0x3edff70', 'cases 652, all equal to the model; coverage {"a2u_table_grew": 80, "accepted": 418, "appended_at_limit_minus_1": 9, "appended_row": 275, "bonus_saturating": 160, "deadline_crosses_midnight": 40, "deadline_from_leap_second": 39, "deadline_max_fallback": 6, "named_table_grew": 85, "new_owner_entry": 113, "old_set_nodes_freed": 79, "once_called": 9, "pending_added": 68, "pending_replaced": 75, "pending_table_grew": 63, "replaced_row": 143, "status_0x56_name_length": 137, "status_0x59_bound_agent": 56, "status_0x5a_limit": 41, "unlimited_owner_over_limit": 13}', 'alternative readings refuted (cases): {"binding_not_added": 418, "bound_checked_first": 12, "deadline_is_now": 142, "limit_bonus_plus_3": 21, "limit_inclusive": 21, "name_bounds_0_16": 39, "name_bounds_1_17": 34, "pending_extended": 61, "replace_appends": 143, "replace_no_schedule": 143, "unlimited_ignored": 13}', 'mutants killed: 7/7', 'vectors src/node115-agent-erase-state/tests/named_vectors.tsv sha256 bacd383f646f9da214e6884e3b101de0796a2167b1eb9d77af035a75d7fdb7af', 'OK']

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
    funcs, slots = reach(image)
    REACH = frozenset(funcs)
    rel = image.relative()
    for slot, target in CHRONO.items():
        require(rel.get(slot) == target and slots.get(slot) == target, "slot %#x is RELATIVE to %#x" % (slot, target))
    SLOT_REAL.update(slots)
    h = Harness(image)
    rng = random.Random(3914_0009)
    count = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 600
    cases = fixed_cases() + [make_case(rng, i) for i in range(count)]
    results = []
    lines = ["# RE-001-i3914-l1-shared-agent-named-approve-exec: #115 0x3be7200 results (verify.py --write)",
             "# id\tnow day.sec.nanos\towner\tname\tagent\tvalid_until\tbonus\tnamed in\tagent_to_user in"
             "\tpending in\tstatus\tlimit\tnamed out\tagent_to_user out\tpending out"]
    totals = {}
    for i, case in enumerate(cases):
        got = h.run(case)
        require("panic" not in got, "case %d: no panic (%s)" % (i, got.get("panic")))
        if view(got) != view(model(case)):
            gv, mv = view(got), view(model(case))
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
        refuted[name] = sum(1 for case, got in zip(cases, results) if view(got) != view(model(case, name)))
        require(refuted[name] > 0, "alternative reading refuted: " + name)
    killed = {}
    for va, (old, new, what) in MUTANTS.items():
        require(image.blob[image.offset(va)] == old, "mutant site byte %#x" % va)
        hm = Harness(image, {va: new})
        first = None
        for i, case in enumerate(cases):
            got = run_safe(hm, case)
            if "error" in got or "panic" in got or view(got) != view(model(case)):
                first = i
                break
        require(first is not None, "mutant %#x killed" % va)
        killed[hex(va)] = dict(patch="%02x->%02x" % (old, new), meaning=what, first_case=first)
    tsv = "\n".join(lines) + "\n"
    record.update(functions=executed, not_executed=unrun, cases=len(cases), coverage=totals,
                  slots_executed={hex(s): hex(t) for s, t in sorted(SLOT_REAL.items())},
                  refuted_readings=refuted, readings=dict(VARIANTS), mutants=killed,
                  vectors=dict(path=str(VECTORS.relative_to(ROOT)), sha256=digest(tsv.encode())), steps=h.m.steps)
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if write:
        (HERE / "records.json").write_text(text)
        VECTORS.write_text(tsv)
    elif count == 600:
        require((HERE / "records.json").read_text() == text, "records.json matches (rerun with --write)")
        require(VECTORS.read_text() == tsv, "vector file matches (rerun with --write)")
    total = sum(v["instructions"] for v in executed.values())
    ran = sum(v["executed"] for v in executed.values())
    print("functions %d, instructions executed %d/%d; not executed: %s" % (len(executed), ran, total, unrun))
    for f, v in executed.items():
        print("  %s..%s %5d B %4d/%4d" % (f, v["end"], v["size"], v["executed"], v["instructions"]))
    print("slots executed: %s" % ", ".join("%#x->%#x" % st for st in sorted(SLOT_REAL.items())))
    print("cases %d, all equal to the model; coverage %s" % (len(cases), json.dumps(totals, sort_keys=True)))
    print("alternative readings refuted (cases): %s" % json.dumps(refuted, sort_keys=True))
    print("mutants killed: %d/%d" % (len(killed), len(MUTANTS)))
    print("vectors %s sha256 %s" % (VECTORS.relative_to(ROOT), digest(tsv.encode())))
    print("OK")


if __name__ == "__main__":
    main()
