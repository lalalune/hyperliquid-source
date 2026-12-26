"""RE-001 #3914: node #115 pending-agent expiry 0x3be8660 executed end to end on target bytes.

The node binary is never executed. tools/x86_115.py interprets the target's own instructions from the pinned ELF.
Executed for real: the expiry pass 0x3be8660 and every function it reaches (pending-map retain and index rebuild,
BTreeSet extract_if and its predicate, BTreeSet<[u8; 20]> collection and its IntoIter, IndexMap lookup and swap
removal, the SipHash-1-3 writer), plus the target's own BTreeSet insert 0x3900d60 used to build the input sets.
Hooks: the allocator (malloc, sdallocx), memcpy, memmove, memset, memcmp and the panic slots.

    python3 -B research/work-items/RE-001-i3914-l1-shared-pending-expiry-exec/verify.py [--write]

--write regenerates records.json and src/node115-agent-erase-state/tests/expiry_vectors.tsv.
"""
import datetime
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
import x86_115  # noqa: E402
from x86_115 import RAX, RCX, RDI, RDX, RSI, HEAP_BASE, Halt, Machine, load_image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M64 = (1 << 64) - 1

EXPIRY = 0x3be8660          # pending pass (caller 0x2be3ecd through slot 0x64e7900)
SET_INSERT = 0x3900d60      # BTreeSet<([u8; 20], time)> insert, used only to build inputs
HASH = 0x4717440            # SipHash-1-3 of a 20-byte key with (k0, k1)
CALLER_SITE, CALLER_SLOT = 0x2be3ecd, 0x64e7900
CLOSURE_SLOT, CLOSURE = 0x64e9588, 0x43bc600      # RawVec<[u8; 20]>::grow_one of the due-key Vec (RELATIVE)
REHASH_SLOT, REHASH = 0x64ea660, 0x3edbd80        # reserve_rehash (RELATIVE; must not be reached here)
SLOTS = {
    0x64df480: "malloc", 0x64df4a0: "sdallocx", 0x64df508: "memcpy", 0x64df568: "memmove",
    0x64df750: "memset", 0x64dfb50: "memcmp", 0x64df490: "handle_alloc_error", 0x64df4c0: "panic_in_cleanup",
    0x64df588: "realloc", 0x64df580: "rallocx", 0x64df590: "mallocx", 0x64df498: "raw_vec_error",
    0x64df520: "panic_const", 0x64df570: "panic_570", 0x64df620: "panic_bounds", 0x64df6d0: "panic_6d0",
    0x64df730: "panic_730", 0x64df770: "panic_770", 0x64df830: "panic_830", 0x64df848: "panic_sub",
}
EMPTY_GROUP = 0x450150      # static 16 x 0xFF control group of an unallocated table

TRACKER = HEAP_BASE + 0x1000
PROTECTED = HEAP_BASE + 0x1400
NOW = HEAP_BASE + 0x1500
KEYBUF = HEAP_BASE + 0x1600
ARENA = HEAP_BASE + 0x10000
ARENA_END = HEAP_BASE + 0x3F0000
HOOK_BASE = 0xC0DE0000
VECTORS = ROOT / "src/node115-agent-erase-state/tests/expiry_vectors.tsv"

# IndexMap<K, V> (0x48 bytes): entries Vec (cap, ptr, len), RawTable<usize> (ctrl, mask, growth_left, items),
# RandomState (k0, k1). Entry strides and key offsets as read by 0x3be8660 and its callees.
A2U, NONCES, PENDING = 0x90, 0xd8, 0x120
LAYOUT = {  # name: (stride, hash offset, key offset)
    "a2u": (0x30, 0x00, 0x08),       # (hash, agent, user)
    "nonces": (0x40, 0x20, 0x28),    # (VecDeque<u64> cap/ptr/head/len, hash, key)
    "pending": (0x38, 0x00, 0x20),   # (hash, BTreeSet root/height/len, owner)
    "protected": (0x60, 0x40, 0x48),  # (64 opaque bytes, hash, key)
}
NODE_LEN, NODE_EDGES, LEAF_SIZE, INTERNAL_SIZE = 0x16a, 0x170, 0x170, 0x1d0   # BTreeSet<([u8; 20], time)> nodes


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


def packed_date(ce_day):
    """chrono 0.4 NaiveDate (year << 13 | ordinal << 4 | flags) for a proleptic-Gregorian CE day number."""
    d = datetime.date.fromordinal(ce_day)
    y = d.year
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    start = datetime.date(y, 1, 1).toordinal() - 1 + 366     # days from 0000-01-01; 146097 is a multiple of 7
    flags = (0 if leap else 8) | ((start + 3) % 7 + 1)
    return (y << 13) | (d.timetuple().tm_yday << 4) | flags


def signed32(x):
    return x - (1 << 32) if x & 0x80000000 else x


def time_key(t):
    """Order of a (packed date, seconds, nanos) time: signed date, then unsigned words."""
    return (signed32(t[0]), t[1], t[2])


VARIANTS = {   # alternative readings; each must be refuted by at least one target run
    "strict_before_now": "an entry is due only when its time is strictly before now",
    "unsigned_date": "the packed date word compares unsigned",
    "a2u_shift_remove": "agent_to_user removal shifts the tail (IndexMap::shift_remove)",
    "nonce_shift_remove": "nonce removal shifts the tail",
    "due_first_seen_order": "due keys are processed in first-seen order instead of key order",
    "ignore_protected": "nonces are removed even for keys in the caller's map",
    "keep_empty_owner": "an owner whose set becomes empty keeps its pending entry",
    "pending_swap_remove": "emptied pending owners are swap-removed (order not kept)",
}


def model(case, variant=None):
    """Expected state after 0x3be8660, from the reading in the README (independent of the run)."""
    def tk(t):
        return (t[0] if variant == "unsigned_date" else signed32(t[0]), t[1], t[2])
    now = tk(case["now"])
    due, pending = [], []
    for owner, rows in case["pending"]:
        keep = []
        for key, t in sorted(set(rows), key=lambda r: (r[0], tk(r[1]))):
            if tk(t) < now or (tk(t) == now and variant != "strict_before_now"):
                due.append(key)
            else:
                keep.append((key, t))
        if keep or variant == "keep_empty_owner":
            pending.append((owner, keep))
        elif variant == "pending_swap_remove":
            pending.append(None)
    if variant == "pending_swap_remove":   # emulate Vec::swap_remove of each emptied slot, front to back
        out = []
        rows = list(pending)
        i = 0
        while i < len(rows):
            if rows[i] is None:
                rows[i] = rows[-1]
                rows.pop()
            else:
                i += 1
        pending = rows
    if variant == "due_first_seen_order":
        order = list(dict.fromkeys(due))
    else:
        order = sorted(set(due))
    a2u = [tuple(r) for r in case["a2u"]]
    nonces = [tuple(r) for r in case["nonces"]]
    protected = set(case["protected"]) if variant != "ignore_protected" else set()

    def remove(rows, key, shift):
        for i, row in enumerate(rows):
            if row[0] == key:
                if shift:
                    rows.pop(i)
                else:
                    rows[i] = rows[-1]
                    rows.pop()
                return

    for key in order:
        remove(a2u, key, variant == "a2u_shift_remove")
        if key not in protected:
            remove(nonces, key, variant == "nonce_shift_remove")
    return dict(pending=pending, a2u=a2u, nonces=nonces, due=sorted(set(due)))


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


# ---------------------------------------------------------------------------------------------- target facts

def facts(image):
    blob = image.blob
    require(digest(blob) == SHA, "wrong target")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rel = image.relative()
    require(rel.get(CALLER_SLOT) == EXPIRY, "slot 0x64e7900 is RELATIVE to 0x3be8660")
    require(rel.get(CLOSURE_SLOT) == CLOSURE and rel.get(REHASH_SLOT) == REHASH, "closure and rehash slots")
    lo, hi = image.fde(CALLER_SITE)
    code = bytes(blob[image.offset(lo):image.offset(hi)])
    site = [i for i in md.disasm(code, lo) if i.address == CALLER_SITE]
    require(site and site[0].mnemonic == "call" and site[0].op_str == "qword ptr [rip + 0x3903a2d]",
            "0x2be3ecd calls through 0x64e7900")
    require(CALLER_SITE + site[0].size + 0x3903a2d == CALLER_SLOT, "caller slot arithmetic")
    args = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(code, lo) if 0x2be3e9c <= i.address < CALLER_SITE}
    want = {0x2be3e9c: ("lea", "r14, [rbx + 0x3af0]"), 0x2be3ea3: ("lea", "r13, [rbx + 0x968]"),
            0x2be3ec2: ("lea", "rsi, [rsp + 0x60]"), 0x2be3ec7: ("mov", "rdi, r14"), 0x2be3eca: ("mov", "rdx, r13")}
    require(all(args.get(a) == w for a, w in want.items()), "caller arguments: tracker +0x3af0, time copy, map +0x968")
    group = bytes(blob[image.offset(EMPTY_GROUP):image.offset(EMPTY_GROUP) + 16])
    require(group == b"\xff" * 16, "static empty control group")
    return dict(target_sha256=SHA, caller=dict(site=hex(CALLER_SITE), fde=hex(lo), slot=hex(CALLER_SLOT),
                                               arguments={hex(a): " ".join(w) for a, w in want.items()}),
                closure_slot=dict(slot=hex(CLOSURE_SLOT), target=hex(CLOSURE)),
                rehash_slot=dict(slot=hex(REHASH_SLOT), target=hex(REHASH)))


# ---------------------------------------------------------------------------------------------- emulation

class Panicked(Exception):
    pass


class Harness:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = m = Machine(image, patches)
        m.step_limit = 5_000_000
        m.memory.statics[CLOSURE_SLOT] = CLOSURE
        m.memory.statics[REHASH_SLOT] = REHASH
        m.calls[REHASH] = self.h_unexpected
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
    def run(self, case):
        m = self.m
        m.memory.reset()
        self.case = case
        self.arena, self.live, self.frees, self.mallocs, self.memcmps, self.reallocs = ARENA, {}, [], 0, 0, 0
        for k in range(0x168 // 8):
            self.wr(TRACKER + 8 * k, 0x5EED0000 + k)          # +0, +0x48 maps are not touched by this pass
        self.put(NOW, struct.pack("<III", *case["now"]))
        # agent_to_user: (hash, agent, user)
        self.build_map(TRACKER + A2U, "a2u", [bytes(0x1c) + u for _, u in case["a2u"]],
                       [a for a, _ in case["a2u"]], case.get("spare", 0))
        # nonces: VecDeque<u64> (cap, ptr, head, len); slots outside the ring hold a marker
        bodies = []
        for key, cap, head, length in case["nonces"]:
            vp = self.alloc(8 * cap) if cap else 8
            for j in range(cap):
                self.wr(vp + 8 * j, 0xDEAD)
            for j in range(length):
                self.wr(vp + 8 * ((head + j) % cap), 1000 + j)
            bodies.append(struct.pack("<QQQQ", cap, vp, head, length) + bytes(0x20))
        self.build_map(TRACKER + NONCES, "nonces", bodies, [n[0] for n in case["nonces"]], case.get("spare", 0))
        # pending: build each set in a scratch slot with the target insert, then place it in the entry
        bodies = []
        for owner, rows in case["pending"]:
            scratch = self.alloc(24)
            self.build_set(scratch, rows)
            got, _ = self.walk_set(scratch)
            require(got == sorted(set(rows), key=lambda r: (r[0], time_key(r[1]))), "built set is sorted and unique")
            bodies.append(bytes(8) + self.get(scratch, 24) + bytes(0x18))
            del self.live[scratch]
        self.build_map(TRACKER + PENDING, "pending", bodies, [o for o, _ in case["pending"]], case.get("spare", 0))
        self.build_map(PROTECTED, "protected", [bytes(0x60)] * len(case["protected"]), case["protected"])
        before = dict(self.live)
        self.frees, self.mallocs = [], 0
        try:
            self.call(EXPIRY, {RDI: TRACKER, RSI: NOW, RDX: PROTECTED})
        except Panicked as p:
            return dict(panic=list(map(str, p.args[0])))
        # read back
        out = {}
        pm = self.read_map(TRACKER + PENDING, "pending")
        if pm["mask"]:   # the rebuilt (or untouched) pending index equals a fresh insert in entry order
            ctrl, slots = table_model([int.from_bytes(r[:8], "little") for r in pm["rows"]], pm["mask"] + 1)
            require(self.get(pm["ctrl"], pm["mask"] + 17) == bytes(ctrl), "pending control bytes")
            require(all(self.rd(pm["ctrl"] - 8 * (s + 1)) == i for s, i in slots.items()), "pending index slots")
        pending, reach = [], set()
        for row in pm["rows"]:
            scratch = self.alloc(24)
            self.put(scratch, row[8:0x20])
            items, nodes = self.walk_set(scratch)
            del self.live[scratch]
            reach.update(n for n, _ in nodes)
            for n, size in nodes:
                require(self.live.get(n) == size, "live tree node with its size")
            pending.append((row[0x20:0x34], items))
        a2u = self.read_map(TRACKER + A2U, "a2u")
        nonces = self.read_map(TRACKER + NONCES, "nonces")
        prot = self.read_map(PROTECTED, "protected")
        nrows = []
        for row in nonces["rows"]:
            cap, vp, head, length = struct.unpack_from("<QQQQ", row)
            require([self.rd(vp + 8 * ((head + j) % cap)) for j in range(length)] == [1000 + j for j in range(length)],
                    "kept nonce deque contents")
            nrows.append((row[0x28:0x3c], cap, head, length))
            if cap:
                reach.add(vp)
        for mp in (pm, a2u, nonces, prot):
            if mp["cap"]:
                reach.add(mp["ptr"])
            if mp["table"] is not None:
                reach.add(mp["table"])
        require(set(self.live) == reach, "no leak and no early free: live allocations are exactly the reachable ones")
        for k in list(range(0, A2U // 8)):
            require(self.rd(TRACKER + 8 * k) == 0x5EED0000 + k, "primary and named maps untouched")
        require(self.get(NOW, 12) == struct.pack("<III", *case["now"]), "now untouched")
        out["pending"] = pending
        out["a2u"] = [(r[8:0x1c], r[0x1c:0x30]) for r in a2u["rows"]]
        out["nonces"] = nrows
        out["protected_rows"] = len(prot["rows"])
        out["mallocs"] = self.mallocs
        out["frees"] = sorted(self.frees)
        out["tables"] = dict(pending=(pm["mask"], pm["growth"]), a2u=(a2u["mask"], a2u["growth"]),
                             nonces=(nonces["mask"], nonces["growth"]))
        return out


REACH = frozenset()   # filled in main(): every function the expiry pass and the set insert may run


def reach(image):
    """Direct call/jmp closure of the executed entries (the unwinder import is never reached)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    funcs, todo = {}, [EXPIRY, SET_INSERT, HASH, CLOSURE]
    while todo:
        f = todo.pop()
        if f in funcs or f in (0x63f0a50, 0x3935f50):   # unwinder import; landing-pad-only set drop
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
    day = rng.choice([719163, 739000, 739001, 1, 3652059, rng.randrange(1, 3652059)])
    sec = rng.choice([0, 1, 59, 3600, 86399, rng.randrange(86400)])
    nanos = rng.choice([0, 1, 999_999_999, 1_000_000_000, 1_999_999_999, rng.randrange(10**9)])
    if nanos >= 10**9 and sec % 60 != 59:     # keep `now` a valid chrono time (leap nanos only at second 59)
        sec = sec - sec % 60 + 59
    now = (packed_date(day), sec, nanos)
    pool = [key(rng) for _ in range(rng.randrange(1, 14))]

    def near():
        r = rng.random()
        if r < 0.25:
            return now
        if r < 0.5:   # one word off
            w = rng.randrange(3)
            t = list(now)
            t[w] = (t[w] + rng.choice([1, -1])) & 0xFFFFFFFF
            return tuple(t)
        if r < 0.6:   # adjacent days
            d = min(max(day + rng.choice([-1, 1]), 1), 3652059)
            return (packed_date(d), rng.randrange(86400), rng.randrange(10**9))
        if r < 0.65:  # negative or huge packed dates (signed comparison)
            return (rng.choice([0x80000010, 0xFFFFE01F, 0x7FFFE01F]), rng.randrange(86400), 0)
        return (packed_date(rng.randrange(1, 3652059)), rng.randrange(86400), rng.randrange(2 * 10**9))

    owners = rng.sample([key(rng) for _ in range(8)], rng.randrange(0, 7))
    big = idx % 7 == 0
    pending = []
    for o in owners:
        n = rng.randrange(0, 40 if big else 6)
        rows = [(rng.choice(pool), near()) for _ in range(n)]
        if n == 0 and rng.random() < 0.5:
            rows = [(rng.choice(pool), near())]
        pending.append((o, rows))
    users = [key(rng) for _ in range(4)]
    extra = [key(rng) for _ in range(4)]
    a2u_keys = rng.sample(pool + extra, rng.randrange(0, min(len(pool) + 4, 12)))
    if idx % 5 == 1:
        a2u_keys = a2u_keys[:1]
    a2u = [(k, rng.choice(users)) for k in a2u_keys]
    n_keys = rng.sample(pool + extra, rng.randrange(0, min(len(pool) + 4, 12)))
    if idx % 5 == 2:
        n_keys = n_keys[:1]
    nonces = []
    for k in n_keys:
        cap = rng.choice([0, 0, 1, 3, 7])
        nonces.append((k, cap, rng.randrange(cap) if cap else 0, rng.randrange(cap + 1)))
    p_keys = rng.sample(pool + extra[:3], rng.randrange(0, min(len(pool) + 3, 8)))
    if idx % 4 == 3:
        p_keys = p_keys[:1]
    hashers = {k: (rng.randrange(1 << 64), rng.randrange(1 << 64)) for k in LAYOUT}
    return dict(day=day, now=now, pending=pending, a2u=a2u, nonces=nonces, protected=p_keys, hashers=hashers,
                spare=rng.choice([0, 0, 1, 5]), alloc_empty_table=rng.random() < 0.2)


def fixed_cases():
    """Hand-written edges: nothing at all; one owner with an empty set; a due key everywhere."""
    k = [bytes([i]) * 20 for i in range(8)]
    now = (packed_date(719163), 86399, 1_999_999_999)
    base = dict(day=719163, now=now, hashers={n: (1, 2) for n in LAYOUT}, spare=0, alloc_empty_table=False)
    return [
        dict(base, pending=[], a2u=[], nonces=[], protected=[]),
        dict(base, pending=[(k[1], [])], a2u=[], nonces=[], protected=[]),
        dict(base, pending=[(k[1], [(k[2], now)]), (k[3], [(k[2], now), (k[4], (now[0], now[1], now[2] + 1))])],
             a2u=[(k[2], k[1])], nonces=[(k[2], 3, 2, 2)], protected=[k[2]]),
        dict(base, pending=[(k[1], [(k[2], now)])], a2u=[(k[5], k[1]), (k[2], k[1]), (k[6], k[1])],
             nonces=[(k[5], 1, 0, 1), (k[2], 1, 0, 0), (k[6], 0, 0, 0)], protected=[k[5], k[6]]),
    ]


def got_view(got):
    return dict(pending=[(o, [(k, tuple(t)) for k, t in rows]) for o, rows in got["pending"]],
                a2u=list(got["a2u"]), nonces=list(got["nonces"]))


def model_view(case, variant=None):
    e = model(case, variant)
    return dict(pending=[(o, [(k, tuple(t)) for k, t in rows]) for o, rows in e["pending"]],
                a2u=[tuple(r) for r in e["a2u"]], nonces=[tuple(r) for r in e["nonces"]])


def stats_of(case, got):
    e = model(case)
    due = set(e["due"])
    prot = set(case["protected"])
    times = [t for _, rows in case["pending"] for _, t in rows]
    return {
        "due_keys": len(due),
        "a2u_removed": len(case["a2u"]) - len(got["a2u"]),
        "a2u_removed_single_entry": int(len(case["a2u"]) == 1 and len(got["a2u"]) == 0),
        "nonce_removed": len(case["nonces"]) - len(got["nonces"]),
        "nonce_kept_protected": sum(1 for n in case["nonces"] if n[0] in due and n[0] in prot),
        "owners_dropped": len(case["pending"]) - len(got["pending"]),
        "entries_equal_to_now": sum(1 for t in times if tuple(t) == tuple(case["now"])),
        "entries_negative_date": sum(1 for t in times if t[0] & 0x80000000),
        "multi_level_sets": sum(1 for _, rows in case["pending"] if len(set(rows)) > 11),
        "key_due_under_two_owners": int(any(sum(1 for _, rows in case["pending"]
                                                 if any(k == d and time_key(t) <= time_key(case["now"])
                                                        for k, t in rows)) > 1 for d in due)),
    }


MUTANTS = {   # one-byte target patches; each must change some result
    0x3913a48: (0x9f, 0x9c, "extract_if predicate: date setg -> setl"),
    0x3913a56: (0x97, 0x92, "extract_if predicate: seconds seta -> setb"),
    0x3913a62: (0x77, 0x73, "extract_if predicate: nanos ja -> jae (an entry equal to now is kept)"),
    0x3be878f: (0x01, 0x02, "agent_to_user single-entry path taken for length 2"),
    0x3be8877: (0x84, 0x85, "caller-map lookup result inverted"),
    0x3be88ae: (0x84, 0x85, "single-entry caller-map compare inverted"),
    0x3d96fe7: (0x74, 0x75, "emptied pending set kept / non-empty set dropped"),
}


def run_safe(h, case):
    try:
        return h.run(case)
    except (Halt, SystemExit, Panicked, KeyError, IndexError) as e:
        return dict(error=str(e)[:120])


def tsv_line(i, case, got):
    hx = lambda b: b.hex()
    t = lambda w: "%d.%d.%d" % (signed32(w[0]), w[1], w[2])
    vals = lambda length: ".".join(str(1000 + j) for j in range(length)) or "-"

    def pend(rows):
        return ";".join(hx(o) + ":" + ",".join(hx(k) + "/" + t(w) for k, w in r) for o, r in rows) or "-"
    a2u = lambda rows: ",".join(hx(a) + "/" + hx(u) for a, u in rows) or "-"
    non = lambda rows: ",".join(hx(k) + "/" + vals(length) for k, _, _, length in rows) or "-"
    return "\t".join([str(i), "%d.%d.%d" % (case["day"], case["now"][1], case["now"][2]),
                      pend(case["pending"]), a2u(case["a2u"]), non(case["nonces"]),
                      ",".join(hx(k) for k in case["protected"]) or "-",
                      pend(got["pending"]), a2u(got["a2u"]), non(got["nonces"])])


EXPECTED_OFFLINE_LOG_EXACT = ['functions 29, instructions executed 2918/4867', '  0x34bd400..0x34bdd9a  2458 B  187/ 539', '  0x34bdda0..0x34be763  2499 B  270/ 538', '  0x3526e50..0x35270d8   648 B   70/ 141', '  0x352a690..0x352a97f   751 B   66/ 158', '  0x3534340..0x35346f5   949 B  125/ 207', '  0x35aad30..0x35ab4da  1962 B  161/ 389', '  0x35bcbf0..0x35bce8d   669 B   89/ 138', '  0x35c0cf0..0x35c0f14   548 B   35/ 159', '  0x370cdc0..0x370cedd   285 B   61/  68', '  0x370e9c0..0x370ead5   277 B   60/  67', '  0x3900d60..0x3900ee5   389 B  104/ 106', '  0x39094e0..0x390988a   938 B  150/ 225', '  0x39139b0..0x3913c00   592 B  130/ 147', '  0x392ffe0..0x3930331   849 B   38/ 209', '  0x3be8660..0x3be8984   804 B  146/ 165', '  0x3d3a760..0x3d3a92b   459 B  101/ 116', '  0x3d96e50..0x3d97260  1040 B  185/ 226', '  0x3ec5d20..0x3ec5e93   371 B   68/  90', '  0x3ed26e0..0x3ed2802   290 B   62/  76', '  0x3ed2e10..0x3ed30f9   745 B  100/ 180', '  0x3ed4360..0x3ed463e   734 B  139/ 167', '  0x3ed5ab0..0x3ed5dd6   806 B  149/ 188', '  0x3ee6e80..0x3ee6fac   300 B   62/  76', '  0x3ee6fb0..0x3ee70ec   316 B   63/  78', '  0x43bc600..0x43bc664   100 B   24/  27', '  0x43bd550..0x43bd639   233 B   54/  74', '  0x45927a0..0x4592977   471 B   57/ 141', '  0x4715f30..0x4716066   310 B   71/  81', '  0x4717440..0x47175ab   363 B   91/  91', 'cases 604, all equal to the model; coverage {"a2u_removed": 676, "a2u_removed_single_entry": 30, "due_keys": 1954, "entries_equal_to_now": 2335, "entries_negative_date": 326, "key_due_under_two_owners": 322, "multi_level_sets": 170, "nonce_kept_protected": 183, "nonce_removed": 471, "owners_dropped": 643}', 'alternative readings refuted (cases): {"a2u_shift_remove": 163, "due_first_seen_order": 53, "ignore_protected": 138, "keep_empty_owner": 344, "nonce_shift_remove": 118, "pending_swap_remove": 137, "strict_before_now": 455, "unsigned_date": 199}', 'mutants killed: 7/7', 'vectors src/node115-agent-erase-state/tests/expiry_vectors.tsv sha256 984acd22ab67f50ea7327c86a2a887ece939f91efdf93a70ff27402f8247746e', 'OK']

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
    rng = random.Random(3914_0005)
    cases = fixed_cases() + [make_case(rng, i) for i in range(600)]
    results, lines = [], ["# RE-001-i3914-l1-shared-pending-expiry-exec: #115 0x3be8660 results (verify.py --write)",
                          "# id\tnow day.sec.nanos\tpending in\tagent_to_user in\tnonces in\tcaller map keys"
                          "\tpending out\tagent_to_user out\tnonces out"]
    totals = {}
    for i, case in enumerate(cases):
        got = h.run(case)
        require("panic" not in got, "case %d: no panic (%s)" % (i, got.get("panic")))
        require(got_view(got) == model_view(case), "case %d: target result equals the model" % i)
        for k, v in stats_of(case, got).items():
            totals[k] = totals.get(k, 0) + v
        results.append(got)
        lines.append(tsv_line(i, case, got))
    executed = {}
    for f, (hi, body, insns) in sorted(funcs.items()):
        seen = sum(1 for ins in insns if ins.address in h.m.seen)
        executed[hex(f)] = dict(end=hex(hi), size=hi - f, body_sha256=digest(body), instructions=len(insns),
                                executed=seen)
    require(all(v["executed"] for v in executed.values()), "every reached function runs")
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
    record.update(functions=executed, cases=len(cases), coverage=totals, refuted_readings=refuted,
                  readings={k: v for k, v in VARIANTS.items()}, mutants=killed,
                  vectors=dict(path=str(VECTORS.relative_to(ROOT)), sha256=digest(tsv.encode())),
                  steps=h.m.steps)
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if write:
        (HERE / "records.json").write_text(text)
        VECTORS.write_text(tsv)
    else:
        require((HERE / "records.json").read_text() == text, "records.json matches (rerun with --write)")
        require(VECTORS.read_text() == tsv, "vector file matches (rerun with --write)")
    total = sum(v["instructions"] for v in executed.values())
    ran = sum(v["executed"] for v in executed.values())
    print("functions %d, instructions executed %d/%d" % (len(executed), ran, total))
    for f, v in executed.items():
        print("  %s..%s %5d B %4d/%4d" % (f, v["end"], v["size"], v["executed"], v["instructions"]))
    print("cases %d, all equal to the model; coverage %s" % (len(cases), json.dumps(totals, sort_keys=True)))
    print("alternative readings refuted (cases): %s" % json.dumps(refuted, sort_keys=True))
    print("mutants killed: %d/%d" % (len(killed), len(MUTANTS)))
    print("vectors %s sha256 %s" % (VECTORS.relative_to(ROOT), digest(tsv.encode())))
    print("OK")


if __name__ == "__main__":
    main()
