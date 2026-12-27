"""RE-001 #3914: node #115 primary-agent approval write 0x3be8990 executed end to end on target bytes.

The node binary is never executed. tools/x86_115.py interprets the target's own instructions from the pinned ELF.
Executed for real: 0x3be8990 and every function it reaches by direct call or through the RELATIVE slots in SLOT_REAL
(agent_to_user and primary lookups, the primary swap-remove, the primary and agent_to_user inserts with growth, the
chrono time arithmetic behind the six-second deadline, the BTreeSet insert, the pending-map insert with growth and the
drop of the replaced set), plus the target's own BTreeSet insert 0x3900d60 used to build the input sets. Hooks: the allocator (malloc, sdallocx, realloc), memcpy, memmove,
memset, memcmp/bcmp and the panic slots.

    python3 -B research/work-items/RE-001-i3914-l1-shared-agent-approve-exec/verify.py [--write]

--write regenerates records.json and src/node115-agent-erase-state/tests/approve_vectors.tsv.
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

APPROVE = 0x3be8990         # primary approval (RDI status out, RSI tracker, RDX owner, RCX now, R8 MainAgent)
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
    0x64df830: "panic_830", 0x64df848: "panic_sub", 0x64df6b8: "panic", 0x64df5d0: "panic_5d0",
}
NOT_REAL = (0x63f0a50, 0x3935f50, 0x3933940)   # unwinder import; landing-pad-only drops
EMPTY_GROUP = 0x450150      # static 16 x 0xFF control group of an unallocated table
MAX_TIME = 0x4679d0         # 12-byte maximum date-time used when the deadline overflows

TRACKER = HEAP_BASE + 0x1000
OWNER = HEAP_BASE + 0x1400
NOW = HEAP_BASE + 0x1500
AGENT = HEAP_BASE + 0x1580
STATUS = HEAP_BASE + 0x1700
KEYBUF = HEAP_BASE + 0x1600
ARENA = HEAP_BASE + 0x10000
ARENA_END = HEAP_BASE + 0x3F0000
HOOK_BASE = 0xC0DE0000
VECTORS = ROOT / "src/node115-agent-erase-state/tests/approve_vectors.tsv"

PRIMARY, A2U, PENDING, TRACKER_SIZE = 0x0, 0x90, 0x120, 0x168
LAYOUT = {  # name: (stride, hash offset, key offset); same layouts as the sweep packet
    "primary": (0x40, 0x20, 0x28),   # (valid_until date/secs/nanos, agent [u8; 20], hash, owner)
    "a2u": (0x30, 0x00, 0x08),       # (hash, agent, user)
    "pending": (0x38, 0x00, 0x20),   # (hash, BTreeSet root/height/len, owner)
}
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
    "clear_shift_remove": "clearing removes the owner's primary row keeping the order of the others",
    "clear_no_schedule": "clearing does not schedule the displaced agent",
    "refresh_rejected": "re-approving the owner's current agent is refused",
    "foreign_agent_accepted": "an agent bound to another user may be approved",
    "replace_no_schedule": "replacing the primary does not schedule the displaced agent",
    "binding_not_added": "a new agent is not recorded in agent_to_user",
    "stale_binding_removed": "the displaced agent's agent_to_user row is removed",
    "replace_moves_to_end": "a replaced primary row moves to the end of the map",
    "pending_extended": "the owner's pending set is extended, not replaced",
    "deadline_is_now": "the deadline is the write time itself",
}
ZERO = bytes(20)


def model(case, variant=None):
    """Expected (status, primary, a2u, pending) after 0x3be8990, from the README reading (independent of the run)."""
    owner, agent, until = case["owner"], case["agent"], case["until"]
    primary = [list(r) for r in case["primary"]]
    a2u = list(case["a2u"])
    pending = [(o, list(rows)) for o, rows in case["pending"]]
    cur = next((i for i, r in enumerate(primary) if r[0] == owner), None)
    displaced, status = None, 0x1a2
    bound = next((u for a, u in a2u if a == agent), None)
    if agent == ZERO:
        if cur is not None:
            displaced = primary[cur][1]
            if variant == "clear_shift_remove":
                primary.pop(cur)
            else:
                primary[cur] = primary[-1]
                primary.pop()
            if variant == "clear_no_schedule":
                displaced = None
    elif bound is not None:
        ok = (bound == owner or variant == "foreign_agent_accepted") and cur is not None and primary[cur][1] == agent
        if variant == "refresh_rejected" or not ok:
            status = 0x54
        else:
            primary[cur][2] = until
    else:
        if variant != "binding_not_added":
            a2u.append((agent, owner))
        if cur is None:
            primary.append([owner, agent, until])
        else:
            displaced = primary[cur][1]
            if variant == "replace_moves_to_end":
                primary.pop(cur)
                primary.append([owner, agent, until])
            else:
                primary[cur] = [owner, agent, until]
            if variant == "stale_binding_removed":
                a2u = [r for r in a2u if r[0] != displaced]
            if variant == "replace_no_schedule":
                displaced = None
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
    return dict(status=status, primary=[tuple(r) for r in primary], a2u=a2u, pending=normal(pending))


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

    def run(self, case):
        m = self.m
        m.memory.reset()
        self.case = case
        self.arena, self.live, self.frees, self.bcmps = ARENA, {}, [], 0
        self.put(TRACKER, bytes([FILL]) * TRACKER_SIZE)
        self.put(NOW, struct.pack("<III", *case["now_words"]))
        self.put(OWNER, case["owner"])
        argument = self.put_until(case["until"]) + case["agent"]
        self.put(AGENT, argument)
        self.wr(STATUS, 0xFFFF, 2)
        self.build_map(TRACKER + PRIMARY, "primary", [self.put_until(u) + a + bytes(0x20) for _, a, u in case["primary"]],
                       [o for o, _, _ in case["primary"]], case["spare"], case["alloc_empty_table"])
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
            return self.get(TRACKER + 0x48, A2U - 0x48) + self.get(TRACKER + A2U + 0x48, PENDING - A2U - 0x48)
        before = outside()
        self.frees = []
        try:
            self.call(APPROVE, {RDI: STATUS, RSI: TRACKER, RDX: OWNER, RCX: NOW, R8: AGENT})
        except Panicked as p:
            return dict(panic=list(map(str, p.args[0])))
        require(outside() == before, "tracker bytes outside the primary, agent_to_user and pending maps unchanged")
        require(self.get(NOW, 12) == struct.pack("<III", *case["now_words"]), "now untouched")
        require(self.get(OWNER, 20) == case["owner"], "owner untouched")
        require(self.get(AGENT, 32) == argument, "argument untouched")
        reach = set()

        def own(ptr, size):
            require(self.live.get(ptr) == size, "live allocation %#x of %d bytes" % (ptr, size))
            reach.add(ptr)

        out = {"status": self.rd(STATUS, 2)}
        pm = self.read_map(TRACKER + PRIMARY, "primary")
        out["primary"] = [(r[0x28:0x3c], r[0xc:0x20], self.until(r[0:12])) for r in pm["rows"]]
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
        for mp in (pm, am, qm):
            if mp["cap"]:
                reach.add(mp["ptr"])
            if mp["table"] is not None:
                reach.add(mp["table"])
        require(set(self.live) == reach, "no leak and no early free: live allocations are exactly the reachable ones")
        out["freed"] = sorted(self.frees)
        out["masks"] = (pm["mask"], am["mask"], qm["mask"])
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
    require((lo, hi) == (APPROVE, 0x3be8dc1), "FDE of 0x3be8990 is 0x3be8990..0x3be8dc1")
    group = bytes(blob[image.offset(EMPTY_GROUP):image.offset(EMPTY_GROUP) + 16])
    require(group == b"\xff" * 16, "static empty control group")
    MAX_WORDS = struct.unpack_from("<III", blob, image.offset(MAX_TIME))
    require(MAX_WORDS == (packed_date(MAX_DAY), 86399, 999_999_999), "maximum date-time constant")
    six = struct.unpack_from("<d", blob, image.offset(0x458e08))[0]
    require(six == 6.0, "duration literal 6.0 at 0x458e08")
    return dict(target_sha256=SHA, approve=dict(entry=hex(lo), end=hex(hi)),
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


def make_case(rng, idx):
    day = rng.choice([719163, 739000, 739001, 1, MAX_DAY, MAX_DAY - 1, rng.randrange(1, MAX_DAY)])
    sec = rng.choice([0, 1, 59, 86393, 86394, 86399, rng.randrange(86400)])
    nanos = rng.choice([0, 1, 999_999_999, 1_000_000_000, 1_999_999_999, rng.randrange(10**9)])
    if nanos >= 10**9 and sec % 60 != 59:     # keep `now` a valid chrono time (leap nanos only at second 59)
        sec = sec - sec % 60 + 59
    now_words = (packed_date(day), sec, nanos)
    users = [key(rng) for _ in range(rng.randrange(1, 9 if idx % 5 else 16))]

    def until():
        r = rng.random()
        if r < 0.3:
            return None
        if r < 0.45:
            return now_words
        return (packed_date(rng.randrange(1, MAX_DAY)), rng.randrange(86400), rng.randrange(2 * 10**9))

    primary = [(u, key(rng), until()) for u in rng.sample(users, rng.randrange(0, len(users) + 1))]
    a2u = [(a, u) for u, a, _ in primary if rng.random() < 0.85]
    a2u += [(key(rng), rng.choice(users)) for _ in range(rng.randrange(0, 5))]
    a2u += [(a, rng.choice(users)) for u, a, _ in primary if rng.random() < 0.05 and all(a != b for b, _ in a2u)]
    rng.shuffle(a2u)
    r = rng.random()
    owner = rng.choice(primary)[0] if primary and r < 0.6 else (rng.choice(users) if r < 0.85 else key(rng))
    cur = next((a for o, a, _ in primary if o == owner), None)
    r = rng.random()
    if r < 0.2:
        agent = ZERO
    elif r < 0.4 and cur is not None:
        agent = cur                                         # re-approval of the current agent
    elif r < 0.55 and a2u:
        agent = rng.choice(a2u)[0]                          # agent already bound (to this or another user)
    else:
        agent = key(rng)
    t6 = after_six(day, sec, nanos)
    pending = []
    pool = users + [owner] * 2 + [key(rng)]
    for o in dict.fromkeys(rng.sample(pool, rng.randrange(0, min(5, len(pool))))):
        prow = [(key(rng), rng.choice([t6 or now_words, now_words, until() or now_words]))
                for _ in range(rng.randrange(0, 4 if idx % 6 else 20))]
        pending.append((o, prow))
    hashers = {k: (rng.randrange(1 << 64), rng.randrange(1 << 64)) for k in LAYOUT}
    return dict(now=(day, sec, nanos), now_words=now_words, owner=owner, agent=agent, until=until(),
                primary=primary, a2u=a2u, pending=pending, hashers=hashers, spare=rng.choice([0, 0, 1, 4]),
                a2u_spare=rng.choice([0, 0, 2]), pending_spare=rng.choice([0, 0, 0, 3]),
                alloc_empty_table=rng.random() < 0.2)


def fixed_cases():
    """Hand-written edges: clear on an empty tracker, clear of the first of three rows (swap with the last), refresh,
    foreign agent, bound agent without a primary, the
    owner's current agent bound to another user, replacement with an existing pending set, maximum and leap-second
    deadlines, and growth of the primary, agent_to_user and pending tables from 3 to 4 entries."""
    k = [bytes([i]) * 20 for i in range(1, 14)]
    out = []
    for day, sec, nanos in ((719163, 0, 0), (MAX_DAY, 86399, 999_999_999), (739000, 86399, 1_500_000_000),
                            (MAX_DAY, 86393, 5)):
        w = (packed_date(day), sec, nanos)
        base = dict(now=(day, sec, nanos), now_words=w, hashers={n: (3, 4) for n in LAYOUT}, spare=0, a2u_spare=0,
                    pending_spare=0, alloc_empty_table=False, until=None)
        three = [(k[0], k[1], w), (k[2], k[3], None), (k[4], k[5], w)]
        links = [(k[1], k[0]), (k[3], k[2]), (k[5], k[4])]
        pend = [(k[6], [(k[7], w)]), (k[0], [(k[8], w), (k[9], w)]), (k[2], [])]
        out.append(dict(base, owner=k[0], agent=ZERO, primary=[], a2u=[], pending=[]))
        out.append(dict(base, owner=k[0], agent=ZERO, primary=three, a2u=links, pending=pend))
        out.append(dict(base, owner=k[0], agent=k[1], until=w, primary=three, a2u=links, pending=pend))
        out.append(dict(base, owner=k[0], agent=k[3], primary=three, a2u=links, pending=pend))
        out.append(dict(base, owner=k[10], agent=k[11], primary=three, a2u=links + [(k[11], k[10])], pending=pend))
        out.append(dict(base, owner=k[0], agent=k[12], primary=three, a2u=links, pending=pend))
        out.append(dict(base, owner=k[10], agent=k[12], primary=three, a2u=links, pending=pend))
        out.append(dict(base, owner=k[0], agent=k[1], until=w, primary=three, a2u=[(k[1], k[2])] + links[1:],
                        pending=pend))
    return out


def view(d):
    return dict(status=d["status"], primary=list(d["primary"]), a2u=list(d["a2u"]),
                pending=[(o, [(k, tuple(t)) for k, t in rows]) for o, rows in d["pending"]])


def stats_of(case, got):
    e = model(case)
    owner, agent = case["owner"], case["agent"]
    cur = next((a for o, a, _ in case["primary"] if o == owner), None)
    bound = next((u for a, u in case["a2u"] if a == agent), None)
    ok = e["status"] == 0x1a2
    scheduled = ok and (agent == ZERO and cur is not None or agent != ZERO and bound is None and cur is not None)
    n = lambda rows: (buckets_for(max(len(rows), 1)) - 1) if rows else 0
    return {
        "clear_with_primary": int(agent == ZERO and cur is not None),
        "clear_without_primary": int(agent == ZERO and cur is None),
        "refresh": int(agent != ZERO and bound == owner and cur == agent),
        "refused_foreign_agent": int(agent != ZERO and bound is not None and bound != owner),
        "refused_bound_not_primary": int(agent != ZERO and bound == owner and cur != agent),
        "new_agent_first_primary": int(agent != ZERO and bound is None and cur is None),
        "new_agent_replaces_primary": int(agent != ZERO and bound is None and cur is not None),
        "status_0x54": int(e["status"] == 0x54),
        "pending_replaced": int(scheduled and any(o == owner for o, _ in case["pending"])),
        "pending_added": int(scheduled and not any(o == owner for o, _ in case["pending"])),
        "old_set_nodes_freed": sum(1 for s in got["freed"] if s in (LEAF_SIZE, INTERNAL_SIZE)),
        "deadline_max_fallback": int(scheduled and after_six(*case["now"]) is None),
        "deadline_crosses_midnight": int(scheduled and case["now"][1] >= 86394),
        "deadline_from_leap_second": int(scheduled and case["now"][2] >= 10**9),
        "primary_table_grew": int(got["masks"][0] != (n(case["primary"]) if case["primary"] or case["alloc_empty_table"]
                                                      else 0)),
        "a2u_table_grew": int(got["masks"][1] != n(case["a2u"])),
        "pending_table_grew": int(got["masks"][2] != n(case["pending"])),
    }


MUTANTS = {   # one-byte target patches; each must change some result
    0x3be89e1: (0x84, 0x85, "zero-agent test inverted"),
    0x3be8a08: (0x84, 0x85, "agent_to_user hit test inverted"),
    0x3be8a3c: (0x85, 0x84, "bound user compare inverted"),
    0x3be8a50: (0x84, 0x85, "primary-present test inverted"),
    0x3be8a7f: (0x85, 0x84, "current agent compare inverted"),
    0x3be8b87: (0x84, 0x85, "displaced-primary test inverted"),
    0x3be8bc6: (0x00, 0x01, "deadline nanos scale 10^9 -> 10^9 + 1"),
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
    a2u = lambda rows: ",".join(hx(a) + "/" + hx(u) for a, u in rows) or "-"
    pend = lambda rows: ";".join(hx(o) + ":" + ",".join(hx(k) + "/" + w(t) for k, t in sorted(
        set(r), key=lambda x: (x[0], time_key(x[1])))) for o, r in rows) or "-"
    return "\t".join([str(i), "%d.%d.%d" % case["now"], hx(case["owner"]), hx(case["agent"]), w(case["until"]),
                      prim(case["primary"]), a2u(case["a2u"]), pend(case["pending"]), "%#x" % got["status"],
                      prim(got["primary"]), a2u(got["a2u"]), pend(got["pending"])])


EXPECTED_OFFLINE_LOG_EXACT = ["functions 33, instructions executed 2900/4879; not executed: ['0x1681dc0', '0x3ddcee0', '0x43bbb80', '0x43bbe90', '0x43bc3d0', '0x63efe40']", '  0x15ed960..0x15edb81   545 B   48/ 140', '  0x16290d0..0x16292fc   556 B   98/ 145', '  0x162a9a0..0x162ab02   354 B   49/  87', '  0x1681dc0..0x1681dd9    25 B    0/   6', '  0x34bdda0..0x34be763  2499 B  270/ 538', '  0x370cdc0..0x370cedd   285 B   61/  68', '  0x3900d60..0x3900ee5   389 B   79/ 106', '  0x392ffe0..0x3930331   849 B  134/ 209', '  0x3be8990..0x3be8dc1  1073 B  224/ 230', '  0x3ddcee0..0x3ddcffe   286 B    0/  79', '  0x3ddd030..0x3ddd0d2   162 B   36/  44', '  0x3ec5d20..0x3ec5e93   371 B   68/  90', '  0x3eca380..0x3eca781  1025 B  201/ 245', '  0x3eca790..0x3ecac0b  1147 B  202/ 271', '  0x3eccdb0..0x3ecd1b2  1026 B  186/ 246', '  0x3ed5120..0x3ed5414   756 B  143/ 171', '  0x3ed81f0..0x3ed8991  1953 B  179/ 455', '  0x3edff70..0x3ee0711  1953 B  186/ 456', '  0x3ee2470..0x3ee2c11  1953 B  158/ 455', '  0x3ee6d50..0x3ee6e7c   300 B   62/  76', '  0x3ee6fb0..0x3ee70ec   316 B   63/  78', '  0x43bbb80..0x43bbbe4   100 B    0/  27', '  0x43bbe90..0x43bbef4   100 B    0/  27', '  0x43bc3d0..0x43bc434   100 B    0/  27', '  0x43bd550..0x43bd639   233 B   54/  74', '  0x43bd700..0x43bd780   128 B   33/  42', '  0x43bd880..0x43bd90a   138 B   39/  44', '  0x45927a0..0x4592977   471 B   57/ 141', '  0x4715c00..0x4715cf9   249 B   67/  67', '  0x4716b00..0x4716bd5   213 B   57/  61', '  0x4716d90..0x4716e5d   205 B   55/  59', '  0x4717440..0x47175ab   363 B   91/  91', '  0x63efe40..0x63efeb1   113 B    0/  24', 'slots executed: 0x64df870->0x1681dc0, 0x64e0aa0->0x16290d0, 0x64e0f70->0x15ed960, 0x64e0f78->0x162a9a0, 0x64e1890->0x63efe40, 0x64e63c8->0x43bbe90, 0x64e63d0->0x3ee2470, 0x64e63e8->0x43bbb80, 0x64e63f0->0x3ed81f0, 0x64e63f8->0x43bc3d0, 0x64e6400->0x3edff70', 'cases 632, all equal to the model; coverage {"a2u_table_grew": 95, "clear_with_primary": 75, "clear_without_primary": 55, "deadline_crosses_midnight": 77, "deadline_from_leap_second": 77, "deadline_max_fallback": 10, "new_agent_first_primary": 115, "new_agent_replaces_primary": 165, "old_set_nodes_freed": 111, "pending_added": 113, "pending_replaced": 127, "pending_table_grew": 106, "primary_table_grew": 148, "refresh": 78, "refused_bound_not_primary": 30, "refused_foreign_agent": 114, "status_0x54": 144}', 'alternative readings refuted (cases): {"binding_not_added": 280, "clear_no_schedule": 75, "clear_shift_remove": 20, "deadline_is_now": 238, "foreign_agent_accepted": 4, "pending_extended": 97, "refresh_rejected": 78, "replace_moves_to_end": 79, "replace_no_schedule": 165, "stale_binding_removed": 140}', 'mutants killed: 7/7', 'vectors src/node115-agent-erase-state/tests/approve_vectors.tsv sha256 bea35b6b93ff50b23d60626206a3b7bef90406d3a71c33ee2a729d8125f4b066', 'OK']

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
    rng = random.Random(3914_0008)
    count = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 600
    cases = fixed_cases() + [make_case(rng, i) for i in range(count)]
    results = []
    lines = ["# RE-001-i3914-l1-shared-agent-approve-exec: #115 0x3be8990 results (verify.py --write)",
             "# id\tnow day.sec.nanos\towner\tagent\tvalid_until\tprimary in\tagent_to_user in\tpending in"
             "\tstatus\tprimary out\tagent_to_user out\tpending out"]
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
