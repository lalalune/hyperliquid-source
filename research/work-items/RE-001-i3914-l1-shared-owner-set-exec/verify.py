"""RE-001 #3914: node #115 sweep owner set 0x2a8ccc0 executed end to end on target bytes.

The node binary is never executed. tools/x86_115.py interprets the target's own instructions from the pinned ELF.
Executed for real: the owner-set builder 0x2a8ccc0, the rayon bridge helper 0x29f97e0 (also its own recursive
halves), the selection callback 0x24e5f90, the list push 0x2e22350, the table allocation 0x2a34bd0, the reserve
0x26f61e0, the insert 0x26f07b0 and the worker-state accessor 0x5bbd780. A packet-local decoder wrapper serves the
%fs segment (thread-local storage) from a heap page, because tools/x86_115.py decodes no segment prefix.
Hooks: the valuation dispatcher 0x2c32960 and the 0x4716880 lookup (fixtures, as in the sweep-selection-exec packet),
rayon join_context 0x29587b0 and in_worker_cold 0x295a260 (they run the two halves the target packed, by nested
execution of 0x29f97e0), the global registry slot, the allocator slots (malloc, sdallocx, memset, the callback's Vec
grow), the std thread-local lazy initialiser 0x26a0430 and the panic slots.

    python3 -B research/work-items/RE-001-i3914-l1-shared-owner-set-exec/verify.py [--write]

--write regenerates records.json and src/l1-shared/tests/owner_set_vectors.tsv.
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
import x86_115  # noqa: E402
from x86_115 import (RAX, RBP, RCX, RDI, RDX, RSI, RSP, R8, R9, CALLEE_SAVED, HEAP_BASE, Halt,  # noqa: E402
                     Machine, load_image)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M64 = (1 << 64) - 1

BUILD = 0x2a8ccc0          # owner set builder
BRIDGE = 0x29f97e0         # rayon bridge_producer_consumer helper
CALLBACK = 0x24e5f90       # selection fold callback
PUSH = 0x2e22350           # LinkedList<Vec<[u8; 20]>> push_back
TABLE = 0x2a34bd0          # RawTable<usize> with_capacity
RESERVE = 0x26f61e0        # IndexMapCore reserve
INSERT = 0x26f07b0         # IndexMapCore insert_full
WORKER = 0x5bbd780         # &WORKER_THREAD_STATE
REAL = (BUILD, BRIDGE, CALLBACK, PUSH, TABLE, RESERVE, INSERT, WORKER)
CALLER_SITE, CALLER_FDE = 0x2be4066, 0x2bdf8f0
SWEEP_SITE = 0x2be4149

DISPATCH, LOOKUP = 0x2c32960, 0x4716880
JOIN, COLD, CROSS = 0x29587b0, 0x295a260, 0x295f0f0
TLS_INIT = 0x26a0430
GROW_ENTRIES, GROW_EXACT, GROW_AMORT = 0x231dc90, 0x231dfc0, 0x231de40
SLOTS = {  # GOT slot -> role (each served by a hook)
    0x64df480: "malloc", 0x64df4a0: "sdallocx", 0x64df750: "memset", 0x64e4d30: "vec_grow",
    0x64e4e70: "global_registry", 0x64e6300: "reserve_rehash", 0x64e62f8: "entries_grow_one",
    0x64df520: "panic_const", 0x64df6b8: "panic", 0x64df620: "panic_bounds", 0x64df848: "panic_sub",
    0x64df498: "raw_vec_error", 0x64df490: "handle_alloc_error", 0x64df4c0: "panic_in_cleanup",
}
EMPTY_CONSTS = 0x644a810    # two 16-byte constants: the empty RawTable header (ctrl word relocated)
EMPTY_GROUP = 0x450150      # RELATIVE target of that ctrl word; also the capacity-0 ctrl of 0x2a34bd0
OVERFLOW_LOC = 0x6448388    # Location passed when the length sum overflows
TABLE_OVERFLOW_MSG = 0x602cfe   # "Hash table capacity overflow", passed by 0x2a34bd0

FS_BASE = HEAP_BASE + 0x3F0000
TLS_WORKER = FS_BASE - 0x488
TLS_KEYS = FS_BASE - 0x450
OUT = HEAP_BASE + 0x100
MAP = HEAP_BASE + 0x200
COUNTER = HEAP_BASE + 0x240
WORKER_STATE = HEAP_BASE + 0x1000
REGISTRY = HEAP_BASE + 0x2000
GREG = HEAP_BASE + 0x3000
EXCH = HEAP_BASE + 0x10000
ROWS = HEAP_BASE + 0x20000
ARENA = HEAP_BASE + 0x40000
ARENA_END = FS_BASE - 0x1000
NESTED_RET = 0xDEAD1000
HOOK_BASE = 0xC0DE0000
VECTORS = ROOT / "src/l1-shared/tests/owner_set_vectors.tsv"


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------------------- %fs prefix (packet-local)

_decode = x86_115.decode


def decode_fs(read, va):
    """x86_115.decode plus a leading 0x64 (%fs) prefix: the memory operand is moved to the TLS page."""
    if read(va, 1)[0] != 0x64:
        return _decode(read, va)
    row = _decode(lambda a, n: read(a + 1, n), va)
    for name in ("a", "b"):
        op = getattr(row, name)
        if op is not None and op[0] == "m":
            require(not op[5], "no rip-relative %fs operand")
            setattr(row, name, ("m", op[1], op[2], op[3], op[4] + FS_BASE - HEAP_BASE + HEAP_BASE, False))
    row.size += 1
    row.next += 1
    return row


x86_115.decode = decode_fs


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


def selected(case):
    """Kept keys in input order (the sweep-selection rule) and the call trace."""
    kept, trace = [], []
    for i, row in enumerate(case["rows"]):
        key = row["key"]
        if int.from_bytes(key[12:20], "little") % 40 != case["counter"]:
            kept.append(key)
            continue
        keep = False
        for tag in range(5):
            trace.append(("v", i, tag))
            if row["values"][tag]:
                keep = True
                break
        if not keep:
            trace.append(("l", i))
            keep = row["listed"]
        if keep:
            kept.append(key)
    return kept, trace


def first_occurrence(keys):
    out, seen = [], set()
    for k in keys:
        if k not in seen:
            seen.add(k)
            out.append(k)
    return out


def buckets_for(cap):
    if cap < 8:
        return 4 if cap < 4 else 8
    adjusted = cap * 8 // 7
    return 1 << (adjusted - 1).bit_length()


def table_bytes(cap):
    buckets = buckets_for(cap)
    return ((8 * buckets + 15) & ~15) + buckets + 16


def capacity_of(mask):
    return mask if mask < 8 else (mask + 1) // 8 * 7


def table_model(entries, buckets):
    """Control bytes and index slots after inserting entries[i] = (hash, key) in order into a fresh table."""
    mask = buckets - 1
    ctrl = [0xFF] * (buckets + 16)
    slots = {}
    for idx, (h, _) in enumerate(entries):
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
    funcs, bodies = {}, {}
    for start in REAL:
        lo, hi = image.exact_fde(start)
        body = bytes(blob[image.offset(lo):image.offset(hi)])
        insns = list(md.disasm(body, lo))
        require(sum(i.size for i in insns) == len(body), "disassembly covers %#x" % lo)
        funcs[hex(lo)] = dict(end=hex(hi), size=hi - lo, body_sha256=digest(body), instructions=len(insns))
        bodies[lo] = insns
    text_va, text = image.text_bytes()

    def rel32_callers(target):
        sites, at = [], text.find(b"\xe8")
        while at >= 0:
            if at + 5 <= len(text) and text_va + at + 5 + struct.unpack_from("<i", text, at + 1)[0] == target:
                site = text_va + at
                try:
                    lo, hi = image.fde(site)
                except Exception:
                    lo = None
                if lo is not None:
                    code = bytes(blob[image.offset(lo):image.offset(hi)])
                    if any(i.address == site and i.mnemonic == "call" for i in md.disasm(code, lo)):
                        sites.append((site, lo))
            at = text.find(b"\xe8", at + 1)
        return sites

    require(rel32_callers(BUILD) == [(CALLER_SITE, CALLER_FDE)], "only rel32 caller of 0x2a8ccc0 is 0x2be4066")
    bridge_sites = rel32_callers(BRIDGE)
    require((0x2a8cd71, BUILD) in bridge_sites, "0x2a8ccc0 calls the bridge at 0x2a8cd71")
    relative = image.relative()
    require(not [s for s, v in relative.items() if v == BUILD], "no RELATIVE slot names 0x2a8ccc0")
    empty = struct.unpack_from("<4Q", blob, image.offset(EMPTY_CONSTS))
    require(empty == (0, 0, 0, 0) and relative.get(EMPTY_CONSTS) == EMPTY_GROUP, "empty header: ctrl by RELATIVE")
    group = bytes(blob[image.offset(EMPTY_GROUP):image.offset(EMPTY_GROUP) + 16])
    require(group == b"\xff" * 16, "static empty control group is 16 x 0xFF")
    loc = struct.unpack_from("<QII", blob, image.offset(OVERFLOW_LOC) + 8)
    loc_file = relative.get(OVERFLOW_LOC)
    loc_path = bytes(blob[image.offset(loc_file):image.offset(loc_file) + loc[0]]).decode()
    msg = bytes(blob[image.offset(TABLE_OVERFLOW_MSG):image.offset(TABLE_OVERFLOW_MSG) + 28])
    require(msg == b"Hash table capacity overflow", "0x2a34bd0 overflow message")
    calls = {hex(lo): [(hex(i.address), i.op_str) for i in insns if i.mnemonic == "call"]
             for lo, insns in bodies.items()}
    return dict(target_sha256=SHA, functions=funcs, build_caller=dict(site=hex(CALLER_SITE), fde=hex(CALLER_FDE)),
                bridge_rel32_callers=[dict(site=hex(s), fde=hex(lo)) for s, lo in bridge_sites],
                empty_table_header=dict(address=hex(EMPTY_CONSTS), words=[hex(x) for x in empty],
                                        ctrl_relative=hex(EMPTY_GROUP), ctrl_group="ff" * 16),
                overflow_location=dict(address=hex(OVERFLOW_LOC), file=loc_path, line=loc[1], column=loc[2]),
                table_overflow_message=dict(address=hex(TABLE_OVERFLOW_MSG), text=msg.decode()),
                calls=calls), bodies, empty


# ---------------------------------------------------------------------------------------------- emulation

class Panicked(Exception):
    pass


class Harness:
    def __init__(self, image, patches=None, synthetic=False):
        self.m = m = Machine(image, patches)
        m.step_limit = 3_000_000
        m.real = frozenset(REAL) - ({BRIDGE} if synthetic else set())
        m.calls[DISPATCH] = self.h_dispatch
        m.calls[LOOKUP] = self.h_lookup
        m.calls[JOIN] = self.h_join
        m.calls[COLD] = self.h_cold
        m.calls[TLS_INIT] = self.h_tls_init
        for dead in (CROSS, GROW_ENTRIES, GROW_EXACT, GROW_AMORT):
            m.calls[dead] = self.h_unexpected
        if synthetic:
            m.calls[BRIDGE] = self.h_synthetic
        for k, (slot, role) in enumerate(sorted(SLOTS.items())):
            fake = HOOK_BASE + 0x10 * k
            m.memory.statics[slot] = fake
            m.slots[fake] = getattr(self, "h_" + role, None) or self.panic_hook(role)

    def rd(self, a, n=8):
        return self.m.memory.read(a, n)

    def wr(self, a, v, n=8):
        self.m.memory.write(a, n, v)

    # allocator -----------------------------------------------------------------------------------
    def alloc(self, size):
        at = self.arena
        self.arena += (max(size, 1) + 15) & ~15
        require(self.arena <= ARENA_END, "arena exhausted")
        self.live[at] = size
        return at

    def h_malloc(self, m):
        self.mallocs += 1
        if self.mallocs == self.case.get("fail_malloc"):
            m.regs[RAX] = 0
            return
        m.regs[RAX] = self.alloc(m.regs[RDI])

    def h_sdallocx(self, m):
        ptr, size = m.regs[RDI], m.regs[RSI]
        require(self.live.get(ptr) == size, "free of a live allocation with its size (%#x, %d)" % (ptr, size))
        del self.live[ptr]
        self.frees.append(size)

    def h_memset(self, m):
        ptr, byte, n = m.regs[RDI], m.regs[RSI] & 0xFF, m.regs[RDX]
        m.memory.put_bytes(ptr, bytes([byte]) * n)
        m.regs[RAX] = ptr

    def h_vec_grow(self, m):
        v = m.regs[RDI]
        cap, ptr, length = self.rd(v), self.rd(v + 8), self.rd(v + 16)
        require(length == cap, "grow only when full")
        new_cap = max(2 * cap, cap + 1, 4)
        new = self.alloc(20 * new_cap)
        if cap:
            m.memory.copy(new, ptr, 20 * length)
            require(self.live.pop(ptr) == 20 * cap, "grow frees the old buffer")
        self.wr(v, new_cap)
        self.wr(v + 8, new)

    def h_global_registry(self, m):
        self.events.append("global_registry")
        m.regs[RAX] = GREG

    def h_tls_init(self, m):
        require(m.regs[RDI] == TLS_KEYS and m.regs[RSI] == 0, "lazy KEYS initialiser arguments")
        self.events.append("keys_init")
        k0, k1 = self.case["keys"]
        self.wr(TLS_KEYS, k0)
        self.wr(TLS_KEYS + 8, k1)
        self.wr(TLS_KEYS + 0x10, 1, 1)
        m.regs[RAX] = TLS_KEYS

    def h_unexpected(self, m):
        raise Halt("call outside the modelled flows")

    def panic_hook(self, role):
        def hook(m):
            raise Panicked((role, m.regs[RDI], m.regs[RSI]))
        return hook

    # selection callback fixtures -------------------------------------------------------------------
    def row_index(self):
        off = self.m.regs[RBP] - ROWS
        require(off % 0x60 == 0 and off >= 0, "row pointer on a 0x60 boundary")
        return off // 0x60

    def h_dispatch(self, m):
        i = self.row_index()
        require(m.regs[RDI] == EXCH, "dispatcher context is the exchange")
        require(m.memory.bytes_at(m.regs[RDX], 20) == self.case["rows"][i]["key"], "dispatcher gets the row key")
        tag = m.regs[RSI] & 0xFF
        self.trace.append(("v", i, tag))
        m.regs[RAX] = self.case["rows"][i]["values"][tag] & M64

    def h_lookup(self, m):
        i = self.row_index()
        require(m.regs[RDI] == EXCH + 0x3c58, "lookup map is exchange +0x3c58")
        require(m.memory.bytes_at(m.regs[RSI], 20) == self.case["rows"][i]["key"], "lookup gets the row key")
        self.trace.append(("l", i))
        m.regs[RAX] = 0x7E570000 if self.case["rows"][i]["listed"] else 0

    # rayon -----------------------------------------------------------------------------------------
    def nested(self, entry, args, stack):
        m = self.m
        saved = (list(m.regs), list(m.xmm), m.cf, m.zf, m.sf, m.of, m.pf, set(m.unsupported_flags))
        rsp = (m.regs[RSP] - 0x100) & ~0xF
        if len(stack) % 2:
            rsp -= 8
        m.regs[RSP] = rsp
        for reg, value in args.items():
            m.regs[reg] = value
        for value in reversed(stack):
            m.push(value)
        m.push(NESTED_RET)
        callee = {reg: m.regs[reg] for reg in CALLEE_SAVED}
        top, pc = m.regs[RSP], entry
        while pc != NESTED_RET:
            row = m.cache.get(pc)
            if row is None:
                row = m.cache[pc] = x86_115.decode(m.read_code, pc)
            m.seen.add(pc)
            m.steps += 1
            pc = m.step(row)
        require(m.regs[RSP] == top + 8, "nested call balanced")
        require(all(m.regs[r] == v for r, v in callee.items()), "nested call keeps callee-saved registers")
        (m.regs, m.xmm, m.cf, m.zf, m.sf, m.of, m.pf, m.unsupported_flags) = saved

    def halves(self, out, closures, migrated_a):
        rd = self.rd
        b = [rd(closures + 8 * k) for k in range(7)]
        a = [rd(closures + 0x38 + 8 * k) for k in range(6)]
        total, mid, splits, minimum = rd(b[0]), rd(b[1]), rd(b[2]), rd(b[2] + 8)
        require(a[0] == b[1] and a[1] == b[2], "both halves share mid and the splitter")
        require(a[3] == mid and b[3] == a[2] + 0x60 * mid and b[4] == total - mid, "halves split the rows at mid")
        require(a[4:] == b[5:], "both halves fold with the same consumer")
        self.joins.append((total, mid, splits))
        outs = {}
        order = ("b", "a") if self.case["b_first"] else ("a", "b")
        for side in order:
            o = self.alloc(0x18)
            if side == "a":
                self.nested(BRIDGE, {RDI: o, RSI: mid, RDX: int(migrated_a), RCX: splits, R8: minimum, R9: a[2]},
                            [a[3], a[4], a[5]])
            else:
                self.nested(BRIDGE, {RDI: o, RSI: total - mid, RDX: int(self.case["b_migrated"]), RCX: splits,
                                     R8: minimum, R9: b[3]}, [b[4], b[5], b[6]])
            outs[side] = [rd(o + 8 * k) for k in range(3)]
            del self.live[o]
        for k in range(3):
            self.wr(out + 8 * k, outs["a"][k])
            self.wr(out + 0x18 + 8 * k, outs["b"][k])

    def h_join(self, m):
        require(m.regs[RDX] == WORKER_STATE and m.regs[RCX] & 0xFF == 0, "join on the current worker, not injected")
        self.events.append("join")
        self.halves(m.regs[RDI], m.regs[RSI], False)

    def h_cold(self, m):
        require(m.regs[RSI] == REGISTRY + 0x80, "cold injection into the global registry")
        self.events.append("cold")
        self.halves(m.regs[RDI], m.regs[RDX], True)   # rayon in_worker_cold runs op(worker, injected = true)

    def h_synthetic(self, m):
        """Hook for 0x29f97e0 in the synthetic mode: return the case's prepared LinkedList<Vec<[u8; 20]>>."""
        out = m.regs[RDI]
        head = tail = 0
        for vec in self.case["list"]:
            node = self.alloc(0x28)
            cap, length = vec["cap"], vec["len"]
            if vec.get("keys") is not None:
                ptr = self.alloc(20 * cap) if cap else 1
                for k, key in enumerate(vec["keys"]):
                    m.memory.put_bytes(ptr + 20 * k, key)
            else:
                ptr = 0x5A5A0000
            for k, v in enumerate((cap, ptr, length, 0, tail)):
                self.wr(node + 8 * k, v)
            if tail:
                self.wr(tail + 0x18, node)
            else:
                head = node
            tail = node
        self.wr(out, head)
        self.wr(out + 8, tail)
        self.wr(out + 16, len(self.case["list"]))

    # run -------------------------------------------------------------------------------------------
    def run(self, case):
        m = self.m
        m.memory.reset()
        self.case, self.trace, self.events, self.joins = case, [], [], []
        self.arena, self.live, self.frees, self.mallocs = ARENA, {}, [], 0
        self.wr(FS_BASE, FS_BASE)
        self.wr(TLS_WORKER, WORKER_STATE if case["worker"] else 0)
        self.wr(WORKER_STATE + 0x110, REGISTRY)
        self.wr(REGISTRY + 0x208, case["threads"])
        self.wr(GREG, REGISTRY)
        k0, k1 = case["keys"]
        if case["keys_ready"]:
            self.wr(TLS_KEYS, k0)
            self.wr(TLS_KEYS + 8, k1)
            self.wr(TLS_KEYS + 0x10, 1, 1)
        else:
            self.wr(TLS_KEYS + 0x10, 0, 1)
        rows = case.get("rows", [])
        for i, row in enumerate(rows):
            at = ROWS + 0x60 * i
            m.memory.put_bytes(at, bytes(row["filler"]))
            m.memory.put_bytes(at + 0x48, row["key"])
        self.wr(MAP, len(rows) + 3)
        self.wr(MAP + 8, ROWS)
        self.wr(MAP + 16, len(rows))
        self.wr(COUNTER, case["counter"])
        try:
            ret = m.run(BUILD, {RDI: OUT, RSI: MAP, RDX: COUNTER, RCX: EXCH})
        except Panicked as p:
            return dict(panic=p.args[0])
        require(ret == OUT, "returns the out pointer")
        words = [self.rd(OUT + 8 * k) for k in range(9)]
        cap, ptr, length, ctrl, mask, growth, items, h0, h1 = words
        entries = [(self.rd(ptr + 32 * i), m.memory.bytes_at(ptr + 32 * i + 8, 20)) for i in range(length)]
        table = None
        if cap:
            table = dict(ctrl=list(m.memory.bytes_at(ctrl, mask + 1 + 16)),
                         slots={s: self.rd(ctrl - 8 * (s + 1)) for s in range(mask + 1)
                                if not m.memory.bytes_at(ctrl + s, 1)[0] & 0x80})
        return dict(words=words, entries=entries, table=table, trace=self.trace, events=self.events,
                    joins=self.joins, live=dict(self.live), frees=self.frees,
                    tls=(self.rd(TLS_KEYS), self.rd(TLS_KEYS + 8), self.rd(TLS_KEYS + 0x10, 1)))


# ---------------------------------------------------------------------------------------------- vectors

def key_with_bucket(rng, bucket):
    head = bytes(rng.randrange(256) for _ in range(12))
    tail = rng.randrange(1 << 64)
    tail = tail - tail % 40 + bucket
    if tail > M64:
        tail -= 40
    return head + tail.to_bytes(8, "little")


def make_row(rng, counter, pool=None):
    if pool and rng.random() < 0.3:
        key = rng.choice(pool)
    elif counter < 40 and rng.random() < 0.5:
        key = key_with_bucket(rng, counter)
    else:
        key = bytes(rng.randrange(256) for _ in range(20))
    depth = rng.randrange(0, 7)
    vals = [0] * 5
    if depth < 5:
        vals[depth] = rng.choice([1, M64, 1 << 63, 777])
    for t in range(depth + 1, 5):
        vals[t] = rng.choice([0, 0, 1, 99])
    return dict(key=key, values=vals, listed=rng.random() < 0.5,
                filler=[rng.randrange(256) for _ in range(0x48)] + [0] * 0x18)


def gen(rng):
    cases = []

    def case(n, threads, worker=True, counter=None, dup=False, **kw):
        counter = rng.randrange(40) if counter is None else counter
        pool = [bytes(rng.randrange(256) for _ in range(20)) for _ in range(3)] if dup else None
        c = dict(kind="bridge", counter=counter, rows=[make_row(rng, counter, pool) for _ in range(n)],
                 threads=threads, worker=worker, keys=(rng.randrange(1 << 64), rng.randrange(1 << 64)),
                 keys_ready=True, b_first=False, b_migrated=False, dup=dup)
        c.update(kw)
        cases.append(c)

    for n in (0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 64):           # sizes around table and group boundaries
        for threads in (0, 1, 4):
            case(n, threads)
    for counter in (40, M64):                                     # nothing selected: every key is kept
        case(10, 2, counter=counter)
    case(5, 2, keys=(M64, 12345))                                 # k0 increment wraps
    case(5, 2, keys=(0, 0))
    for n in (0, 4, 12):
        case(n, 2, keys_ready=False)                              # lazy KEYS initialiser path
        case(n, 0, worker=False)                                  # no worker: global registry, no split
        case(n, 3, worker=False)                                  # no worker: cold injection
    for _ in range(16):
        case(rng.randrange(2, 40), rng.choice([1, 2, 4, 8, 16]), b_first=True, b_migrated=rng.random() < 0.5)
    for _ in range(12):
        case(rng.randrange(4, 30), rng.choice([0, 2, 8]), dup=True)  # duplicate keys (outside the map's domain)
    for _ in range(140):
        case(rng.randrange(0, 48), rng.choice([0, 1, 2, 3, 4, 8, 16, 32]),
             worker=rng.random() < 0.85, b_first=rng.random() < 0.3, b_migrated=rng.random() < 0.4,
             dup=rng.random() < 0.15, keys_ready=rng.random() < 0.9)
    for fail in (1, 2, 3):                                        # allocation failures
        case(6, 0, fail_malloc=fail)

    def synth(lists, **kw):
        c = dict(kind="synthetic", counter=0, list=lists, threads=0, worker=True,
                 keys=(rng.randrange(1 << 64), rng.randrange(1 << 64)), keys_ready=True, b_first=False,
                 b_migrated=False)
        c.update(kw)
        cases.append(c)

    def vec(keys, slack=0):
        return dict(cap=len(keys) + slack, len=len(keys), keys=keys)

    k = [bytes(rng.randrange(256) for _ in range(20)) for _ in range(12)]
    synth([])
    synth([vec(k[:3]), vec([]), vec(k[2:6], 2), vec([k[0], k[7]])])          # empty Vec node, cross-node dups
    synth([vec(k[:5], 1), vec(k[:5]), vec(k[5:12], 3)])
    synth([vec([k[1]] * 4)])
    synth([dict(cap=1 << 63, len=1 << 63, keys=None), dict(cap=1 << 63, len=1 << 63, keys=None)])  # sum overflow
    synth([dict(cap=1 << 60, len=1 << 60, keys=None)])                         # entries size overflow
    synth([vec(k[:3]), dict(cap=1 << 63, len=0, keys=None), vec(k[3:6])])      # Option<Vec> niche ends the walk
    synth([vec(k[:2]), dict(cap=1 << 63, len=0, keys=None), vec(k[3:6]), vec(k[6:8], 1), vec([])])  # rest dropped
    return cases


def expect(case, empty):
    """What the model predicts for one case: set entries, table, panics."""
    if case["kind"] == "bridge":
        kept, trace = selected(case)
        lists_total = len(kept)
        stream = kept
    else:
        kept, trace, stream, lists_total = None, [], [], 0
        for vec in case["list"]:
            if vec["cap"] == 1 << 63 and vec["keys"] is None and vec["len"] == 0:
                break
            stream += vec["keys"] or []
        sums = [v["len"] for v in case["list"]]
        if sum(sums) > M64:
            return dict(panic=("panic_const", OVERFLOW_LOC))
        lists_total = sum(sums)
        if lists_total > (1 << 61) - 3 or table_bytes(lists_total) > 0x7FFFFFFFFFFFFFF0:
            return dict(panic=("panic", TABLE_OVERFLOW_MSG, 0x39))     # 0x2a34bd0 refuses before the entries
        if lists_total >> 59:
            return dict(panic=("raw_vec_error", 0, lists_total * 32 & M64))
    fail = case.get("fail_malloc")
    nodes = 0
    if case["kind"] == "bridge":
        nodes = None   # depends on the split tree; checked separately
    if fail is not None:
        return dict(fail=fail)
    k0, k1 = case["keys"]
    keys = first_occurrence(stream)
    entries = [(sip13(k0, k1, key), key) for key in keys]
    out = dict(keys=keys, entries=entries, total=lists_total, hasher=(k0, k1), trace=trace, nodes=nodes)
    if lists_total:
        buckets = buckets_for(lists_total)
        ctrl, slots = table_model(entries, buckets)
        out.update(mask=buckets - 1, growth=capacity_of(buckets - 1) - len(keys), ctrl=ctrl, slots=slots)
    return out


def check(case, got, want, empty):
    if "panic" in want:
        require(got.get("panic", (None,))[:len(want["panic"])] == want["panic"], "panic %r" % (want["panic"],))
        return
    if "fail" in want:
        p = got.get("panic")
        require(p is not None and p[0] in ("handle_alloc_error", "raw_vec_error"), "allocation failure panics")
        return
    require("panic" not in got, "unexpected panic %r" % (got.get("panic"),))
    cap, ptr, length, ctrl, mask, growth, items, h0, h1 = got["words"]
    require([e[1] for e in got["entries"]] == want["keys"], "set keys and their order")
    require(got["entries"] == want["entries"], "stored hash = SipHash-1-3(k0, k1, 20 key bytes)")
    require((h0, h1) == want["hasher"], "set hasher keys are the KEYS value before the increment")
    k0, k1 = case["keys"]
    require(got["tls"] == ((k0 + 1) & M64, k1, 1), "thread-local KEYS: k0 + 1, k1 kept, initialised")
    require(cap == want["total"] and length == len(want["keys"]) and items == length, "entries header")
    if want["total"]:
        require(mask == want["mask"] and growth == want["growth"], "table mask and growth_left")
        require(got["table"]["ctrl"] == want["ctrl"], "control bytes")
        require(got["table"]["slots"] == want["slots"], "index slots")
        require(set(got["live"].values()) <= {32 * want["total"], (8 * (mask + 1) + 15 & ~15) + mask + 1 + 16}
                and len(got["live"]) == 2, "only the entries and table allocations stay live")
    else:
        require([ptr, ctrl, mask, growth, items] == [8, empty[0], empty[1], empty[2], empty[3]],
                "empty set: dangling entries and the static empty table (raw ctrl word; RELATIVE -> 0x450150)")
        require(not got["live"], "nothing stays allocated")
    if case["kind"] == "bridge":
        if case["b_first"]:
            require(sorted(got["trace"]) == sorted(want["trace"]), "call multiset")
        else:
            require(got["trace"] == want["trace"], "call order")


def tsv(cases, results):
    lines = ["# counter\tk0\tk1\trows (key_hex:v0,v1,v2,v3,v4:listed)\towner_set (hash_hex:key_hex in set order)\n"]
    for c, (got, want) in zip(cases, results):
        if c["kind"] != "bridge" or "words" not in got:
            continue
        rows = ";".join("%s:%s:%d" % (r["key"].hex(), ",".join("%d" % v for v in r["values"]), r["listed"])
                        for r in c["rows"]) or "-"
        owners = ",".join("%016x:%s" % (h, k.hex()) for h, k in got["entries"]) or "-"
        lines.append("%d\t%d\t%d\t%s\t%s\n" % (c["counter"], c["keys"][0], c["keys"][1], rows, owners))
    return "".join(lines).encode()


MUTANTS = [  # (label, va, original hex, replacement hex)
    ("length sum reads node +0x10 -> +0x08 at 0x2a8cdc2", 0x2a8cdc5, "10", "08"),
    ("KEYS k0 incq -> decq at 0x2a8cdfc", 0x2a8cdff, "03", "0b"),
    ("extend reserve (n+1)>>1 -> (n+1)<<1 at 0x2a8cf9d", 0x2a8cf9f, "ee", "e6"),
    ("hash tail word +0x10 -> +0x0c at 0x2a8cff8", 0x2a8cffb, "10", "0c"),
    ("hash length byte 0x14 -> 0x15 at 0x2a8cf01", 0x2a8cf0a, "14", "15"),
    ("SipHash finalisation 0xff -> 0xfe at 0x2a8d0ea", 0x2a8d0ed, "ff", "fe"),
    ("key stride 0x14 -> 0x10 at 0x2a8d1a2", 0x2a8d1a5, "14", "10"),
    ("list append next +0x18 -> +0x20 at 0x29f9a72", 0x29f9a75, "18", "20"),
    ("insert key tail compare +0x10 -> +0x0c at 0x26f086d", 0x26f0871, "10", "0c"),
    ("mirror control byte +0x10 -> +0x00 at 0x26f0942", 0x26f0946, "10", "00"),
]


def outcome(image, patches, cases, synthetic_split):
    hb, hs = Harness(image, patches), Harness(image, patches, synthetic=True)
    res = []
    for c in cases:
        h = hs if c["kind"] == "synthetic" else hb
        try:
            g = h.run(c)
            res.append(repr((g.get("panic"), g.get("words", [None] * 9)[2:4] if "words" in g else None,
                             g.get("entries"), g.get("table"), g.get("trace"), g.get("tls"),
                             sorted(g.get("live", {}).values()))))
        except (Exception, SystemExit) as e:
            res.append("halt " + str(e)[:80])
    return res


EXPECTED_OFFLINE_LOG_EXACT = ['target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '  0x2a8ccc0..0x2a8d335  1653 B f1c051a79b042471 executed 342/383', '  0x29f97e0..0x29f9b67   903 B edde2fc798742e6f executed 154/200', '  0x24e5f90..0x24e61af   543 B 17758cb497475233 executed 128/144', '  0x2e22350..0x2e223e8   152 B 2f1d9d9f36f5eeae executed 33/46', '  0x2a34bd0..0x2a34d14   324 B 0054ce273d0558a1 executed 86/90', '  0x26f61e0..0x26f6352   370 B 8701204327b6b7bb executed 19/94', '  0x26f07b0..0x26f0b41   913 B c8ab09af4359cd58 executed 140/225', '  0x5bbd780..0x5bbd791    17 B 6f06233e8fc7b357 executed 3/3', 'vectors cases 228 bridge 220 synthetic 8 rows 4609 set_entries 4148 duplicates_dropped 152 joins 2294 cold_injections 565 lazy_key_inits 22 panics 5 model agreement all', 'mutants caught 10 of 10', '  length sum reads node +0x10 -> +0x08 at 0x2a8cdc2            218', '  KEYS k0 incq -> decq at 0x2a8cdfc                            223', '  extend reserve (n+1)>>1 -> (n+1)<<1 at 0x2a8cf9d             160', '  hash tail word +0x10 -> +0x0c at 0x2a8cff8                   214', '  hash length byte 0x14 -> 0x15 at 0x2a8cf01                   214', '  SipHash finalisation 0xff -> 0xfe at 0x2a8d0ea               214', '  key stride 0x14 -> 0x10 at 0x2a8d1a2                         214', '  list append next +0x18 -> +0x20 at 0x29f9a72                 170', '  insert key tail compare +0x10 -> +0x0c at 0x26f086d          37', '  mirror control byte +0x10 -> +0x00 at 0x26f0942              214', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s', 'rust_mutants.sh: caught 9 of 9']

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
    record, bodies, empty = facts(image)
    cases = gen(random.Random(3914_4))
    hb, hs = Harness(image), Harness(image, synthetic=True)
    results = []
    for n, c in enumerate(cases):
        h = hs if c["kind"] == "synthetic" else hb
        got = h.run(c)
        want = expect(c, empty)
        try:
            check(c, got, want, empty)
        except SystemExit as e:
            raise SystemExit("%s (case %d, kind %s)" % (e, n, c["kind"]))
        results.append((got, want))
    seen = hb.m.seen | hs.m.seen
    executed = {}
    for lo, insns in bodies.items():
        missed = [hex(i.address) for i in insns if i.address not in seen]
        executed[hex(lo)] = dict(instructions=len(insns), executed=len(insns) - len(missed), not_executed=missed)
    ok = [g for g, w in results if "words" in g]
    stats = dict(cases=len(cases), bridge=sum(c["kind"] == "bridge" for c in cases),
                 synthetic=sum(c["kind"] == "synthetic" for c in cases),
                 rows=sum(len(c.get("rows", [])) for c in cases),
                 set_entries=sum(len(g["entries"]) for g in ok),
                 duplicates_dropped=sum(w["total"] - len(w["keys"]) for c, (g, w) in zip(cases, results)
                                        if "words" in g and c["kind"] == "bridge"),
                 joins=sum(len(g["joins"]) for g in ok),
                 cold_injections=sum(g["events"].count("cold") for g in ok),
                 lazy_key_inits=sum(g["events"].count("keys_init") for g in ok),
                 panics=sum(1 for g, _ in results if "panic" in g))
    base = outcome(image, None, cases, False)
    caught = []
    for label, va, old, new in MUTANTS:
        off = image.offset(va)
        require(bytes(image.blob[off:off + len(old) // 2]).hex() == old, "mutant base bytes: " + label)
        mut = outcome(image, {va + k: b for k, b in enumerate(bytes.fromhex(new))}, cases, False)
        changed = sum(a != b for a, b in zip(base, mut))
        require(changed > 0, "mutant survived: " + label)
        caught.append(dict(mutant=label, changed_vectors=changed))
    data = tsv(cases, results)
    record.update(vectors=dict(**stats, file=VECTORS.relative_to(ROOT).as_posix(), file_sha256=digest(data)),
                  executed=executed, mutation_controls=caught)
    out = (json.dumps(record, indent=1) + "\n").encode()
    for path, blob in ((HERE / "records.json", out), (VECTORS, data)):
        if write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, "drift in %s" % path.relative_to(ROOT))
    print("target", SHA)
    for lo, e in executed.items():
        f = record["functions"][lo]
        print("  %s..%s %5d B %s executed %d/%d" % (lo, f["end"], f["size"], f["body_sha256"][:16], e["executed"],
                                                    e["instructions"]))
    print("vectors", " ".join("%s %d" % kv for kv in stats.items()), "model agreement all")
    print("mutants caught", len(caught), "of", len(MUTANTS))
    for c in caught:
        print("  %-60s %d" % (c["mutant"], c["changed_vectors"]))


if __name__ == "__main__":
    main()
