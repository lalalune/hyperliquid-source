#!/usr/bin/env python3
"""RE-004 #3913: interpret node #115 register_referrer 0x3c193d0..0x3c1a24b on boundary and seeded cases.

Reads the pinned ELF only; the binary is never executed. The shared offline interpreter
tools/x86_115.py walks the function from its entry to its return in both modes (stack byte zero =
register, nonzero = modify). The function's own code is interpreted, including the volume fold over
a VecDeque ledger, the overflow-saturating sum, both length gates, the in-function B-tree search of
the code index, the 20-byte owner comparison, the old-code removal dispatch, the tree-to-deque
conversion test and every record write. Three callees run as real target code: the two code-index
binary searches 0x455c290 and 0x4556ea0 and VecDeque::wrap_copy 0x4579e10 (48-byte elements).

Hooked boundaries, each checking its arguments: 0x4716f00 (user row lookup), 0x37c6220 (B-tree
ledger iterator), 0x3ccb770 (referrer entry), 0x3cc9c90 (code entry), 0x4548960 / 0x370b790
(referrer insert, deque / tree), 0x45479a0 / 0x3709200 (code insert, deque / tree), 0x39023e0
(tree code removal), 0x3dd33c0 / 0x3904b80 (tree collect and drain); slots malloc, sdallocx,
memcpy, memmove, memcmp, the Ntl overflow reporter 0x4524e40 and the two panics.

    python3 research/work-items/RE-004-i3913-register-referrer-emulation/verify.py [--write]

--write regenerates vectors.tsv, which src/node115-referral-code/tests/emulated_115.rs replays
through node115_referral_code::apply. Without it the file must equal the regenerated text.
"""

import hashlib
import json
import pathlib
import random
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3C193D0, 0x3C1A24B
USER_LOOKUP, LEDGER_NEXT, REF_ENTRY, CODE_ENTRY = 0x4716F00, 0x37C6220, 0x3CCB770, 0x3CC9C90
CODE_SEARCH, OLD_SEARCH, WRAP_COPY = 0x455C290, 0x4556EA0, 0x4579E10
TREE_REMOVE, TREE_COLLECT, TREE_DRAIN = 0x39023E0, 0x3DD33C0, 0x3904B80
REF_DEQUE_INSERT, REF_TREE_INSERT = 0x4548960, 0x370B790
CODE_DEQUE_INSERT, CODE_TREE_INSERT = 0x45479A0, 0x3709200
REAL = (CODE_SEARCH, OLD_SEARCH, WRAP_COPY)
SLOT_MALLOC, SLOT_FREE, SLOT_MEMCPY, SLOT_MEMMOVE, SLOT_MEMCMP = 0x64DF480, 0x64DF4A0, 0x64DF508, 0x64DF568, 0x64DFB50
SLOT_OVERFLOW, SLOT_INDEX_PANIC, SLOT_ALLOC_ERROR = 0x64E4EA8, 0x64DF770, 0x64DF498
SLOTS = (SLOT_MALLOC, SLOT_FREE, SLOT_MEMCPY, SLOT_MEMMOVE, SLOT_MEMCMP, SLOT_OVERFLOW, SLOT_INDEX_PANIC,
         SLOT_ALLOC_ERROR)
OVERFLOW_LOCATION, INDEX_LOCATION = 0x646E990, 0x647DC88
MIN = 1 << 63
M64 = (1 << 64) - 1

H = x.HEAP_BASE
TRACKER, USER_AT, CODE_AT, OUT, ROW = H + 0x1000, H + 0x1400, H + 0x1500, H + 0x1700, H + 0x2000
LEDGER_ROOT, LEDGER_ITEMS, NODE_BASE = H + 0x2F00, H + 0x3000, H + 0x10000
USED = 0x200000
REF_AT, CODES_AT = TRACKER + 0xF8, TRACKER + 0x118
VACANT_MAGIC = 0x7661636E74726565


def require(condition, label):
    if not condition:
        raise ValueError(label)


def addr(n):
    return bytes([n]) * 20


# ---------------------------------------------------------------- cases
# A case: label, mode, user, code, quota, volumes (None = no row), ledger ("deque"/"tree"), ledger head,
# referrers [(user, code, remaining, bucket, quota)], ref repr, codes [(code, owner)], code repr, code head.

def case(label, mode, user, code, quota=7, volumes=(2_000_000,), ledger="deque", lhead=0, refs=(),
         ref_repr="deque", codes=None, code_repr="deque", chead=0):
    if codes is None:
        codes = [(c, u) for u, c, *_ in refs]
    return dict(label=label, mode=mode, user=user, code=code, quota=quota,
                volumes=None if volumes is None else list(volumes), ledger=ledger, lhead=lhead,
                refs=[tuple(r) for r in refs], ref_repr=ref_repr, codes=list(codes), code_repr=code_repr,
                chead=chead)


A, B, C, D = addr(0x11), addr(0x22), addr(0x33), addr(0x44)
E100, E101 = "é" * 50, "é" * 50 + "x"
BIG = [(b"k%02d" % i).decode() for i in range(80)]


def many(n, owner_of=lambda i: addr(0x40 + i % 7)):
    return [(BIG[i], owner_of(i)) for i in range(n)]


def hand_cases():
    r_b = [(B, "BOB", 5, 9, 11)]
    r_ab = [(A, "ALPHA", 3, 4, 6), (B, "BOB", 5, 9, 11)]
    out = [
        case("register: no fee row refuses with 0xa9", 0, A, "NEW", volumes=None, refs=r_b),
        case("register: 999,999 refuses with 0xa9", 0, A, "NEW", volumes=[999_999], refs=r_b),
        case("register: exactly 1,000,000 passes", 0, A, "NEW", volumes=[1_000_000], refs=r_b),
        case("register: split ledger sums to 1,000,000", 0, A, "NEW", volumes=[400_000, 0, 600_000], refs=r_b),
        case("register: wrapped ledger deque sums to 999,999", 0, A, "NEW", volumes=[333_333] * 3, lhead=5,
             refs=r_b),
        case("register: wrapped ledger deque sums to 1,000,000", 0, A, "NEW", volumes=[333_333, 333_334, 333_333],
             lhead=6, refs=r_b),
        case("register: empty ledger deque refuses", 0, A, "NEW", volumes=[], refs=r_b),
        case("register: tree ledger 1,000,000 passes", 0, A, "NEW", volumes=[10, 999_990], ledger="tree", refs=r_b),
        case("register: tree ledger 999,999 refuses", 0, A, "NEW", volumes=[9, 999_990], ledger="tree", refs=r_b),
        case("register: empty tree ledger refuses", 0, A, "NEW", volumes=[], ledger="tree", refs=r_b),
        case("register: overflowing ledger saturates and passes", 0, A, "NEW", volumes=[M64, 1, 5], refs=r_b),
        case("register: overflowing tree ledger saturates and passes", 0, A, "NEW", volumes=[M64 - 1, 2],
             ledger="tree", refs=r_b),
        case("register: 101 bytes with low volume refuses with 0xa9 first", 0, A, "x" * 101, volumes=[1]),
        case("register: 101 bytes refuses with 0xa4", 0, A, "x" * 101),
        case("register: 100 bytes passes", 0, A, "y" * 100),
        case("register: 100 UTF-8 bytes (50 chars) passes", 0, A, E100),
        case("register: 101 UTF-8 bytes refuses with 0xa4", 0, A, E101),
        case("register: empty code passes", 0, A, ""),
        case("register: embedded NUL passes", 0, A, "a\0b"),
        case("register: existing referrer refuses with 0xa8", 0, A, "OTHER", refs=r_ab),
        case("register: existing referrer with taken code still 0xa8", 0, A, "BOB", refs=r_ab),
        case("register: code taken by another refuses with 0xa7", 0, A, "BOB", refs=r_b),
        case("register: code owned by self without record refuses with 0xa7", 0, A, "MINE", refs=r_b,
             codes=[("BOB", B), ("MINE", A)]),
        case("register: case-different code passes", 0, A, "bob", refs=r_b),
        case("register: quota u64::MAX stored", 0, A, "MAXQ", quota=M64, refs=r_b),
        case("register: tree referrers", 0, A, "NEW", refs=r_b, ref_repr="tree"),
        case("register: tree code index", 0, A, "k30x", refs=r_b, codes=many(40), code_repr="tree"),
        case("register: tree code index taken", 0, A, "k07", refs=r_b, codes=many(40), code_repr="tree"),
        case("register: wrapped code deque", 0, A, "k05x", codes=many(12), chead=9),
        case("modify: 101 bytes refuses with 0xa4 without a row", 1, A, "x" * 101, volumes=None, refs=r_ab),
        case("modify: no row, no record, vacant code inserts", 1, A, "FRESH", quota=99, volumes=None, refs=r_b),
        case("modify: no record, occupied code refuses with 0xa7", 1, A, "BOB", volumes=None, refs=r_b),
        case("modify: no record, own unlinked code refuses with 0xa7", 1, A, "MINE", volumes=None, refs=r_b,
             codes=[("BOB", B), ("MINE", A)]),
        case("modify: replace code keeps remaining, resets bucket", 1, A, "ALPHA2", quota=77, volumes=None,
             refs=r_ab),
        case("modify: code owned by another refuses with 0xa7", 1, A, "BOB", volumes=None, refs=r_ab),
        case("modify: same code re-registers", 1, A, "ALPHA", quota=1, volumes=None, refs=r_ab),
        case("modify: alias already owned by self", 1, A, "ALIAS", quota=2, volumes=None, refs=r_ab,
             codes=[("ALIAS", A), ("ALPHA", A), ("BOB", B)]),
        case("modify: stale record code is absent from the index", 1, A, "NEXT", quota=3, volumes=None,
             refs=[(A, "GONE", 1, 1, 1), (B, "BOB", 5, 9, 11)], codes=[("BOB", B)]),
        case("modify: record code owned by another in the index", 1, A, "NEXT", quota=3, volumes=None,
             refs=[(A, "BOB", 1, 1, 1), (B, "BOB", 5, 9, 11)], codes=[("BOB", B)]),
        case("modify: 101 bytes refused for an existing record", 1, A, E101, volumes=None, refs=r_ab),
        case("modify: tree referrers replace", 1, A, "ALPHA2", volumes=None, refs=r_ab, ref_repr="tree"),
        case("modify: wrapped deque removal near the front", 1, addr(0x41), "zz", volumes=None,
             refs=[(addr(0x41), BIG[1], 0, 0, 0)], codes=many(14), chead=10),
        case("modify: wrapped deque removal near the back", 1, addr(0x41), "zz", volumes=None,
             refs=[(addr(0x41), BIG[12], 0, 0, 0)], codes=many(14), chead=10),
        case("modify: tree code index of 32 converts after removal", 1, addr(0x41), "k99", volumes=None,
             refs=[(addr(0x41), BIG[8], 2, 2, 2)], codes=many(32), code_repr="tree"),
        case("modify: tree code index of 33 stays a tree", 1, addr(0x41), "k99", volumes=None,
             refs=[(addr(0x41), BIG[8], 2, 2, 2)], codes=many(33), code_repr="tree"),
        case("modify: tree of 31 converts even when the old code is absent", 1, addr(0x41), "k99", volumes=None,
             refs=[(addr(0x41), "absent", 2, 2, 2)], codes=many(31), code_repr="tree"),
        case("modify: tree search finds another owner", 1, addr(0x41), BIG[9], volumes=None,
             refs=[(addr(0x41), BIG[8], 2, 2, 2)], codes=many(40), code_repr="tree"),
        case("modify: tree search finds own alias", 1, addr(0x41), BIG[15], volumes=None,
             refs=[(addr(0x41), BIG[1], 2, 2, 2)], codes=many(40), code_repr="tree"),
        case("modify: tree search past the last key", 1, addr(0x41), "zzz", volumes=None,
             refs=[(addr(0x41), BIG[8], 2, 2, 2)], codes=many(60), code_repr="tree"),
        case("modify: tree search before the first key", 1, addr(0x41), "a", volumes=None,
             refs=[(addr(0x41), BIG[8], 2, 2, 2)], codes=many(60), code_repr="tree"),
        case("modify: prefix key sorts before longer key", 1, addr(0x41), "k0", volumes=None,
             refs=[(addr(0x41), BIG[8], 2, 2, 2)], codes=many(60), code_repr="tree"),
        case("modify: mode byte 0xff behaves as modify", 0xFF, A, "ALPHA3", volumes=None, refs=r_ab),
        case("modify: empty code replaces an empty code", 1, A, "", quota=4, volumes=None,
             refs=[(A, "", 8, 8, 8), (B, "BOB", 5, 9, 11)]),
    ]
    return out


def seeded_cases(count=160, seed=3913):
    rng = random.Random(seed)
    alphabet = ["a", "b", "A", "é", "\0", "z"]
    out = []
    for n in range(count):
        users = [addr(0x60 + i) for i in range(6)]
        refs, codes, used = [], [], set()
        for u in users:
            if rng.random() < 0.55:
                code = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 4)))
                if code in used:
                    continue
                used.add(code)
                refs.append((u, code, rng.choice((0, 1, 1000, M64)), rng.choice((0, 5, 12345)), rng.choice((0, 9, M64))))
                codes.append((code, u))
        for _ in range(rng.randint(0, 4)):  # unlinked codes, some owned by referrers
            code = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 3)))
            if code not in used:
                used.add(code)
                codes.append((code, rng.choice(users)))
        user = rng.choice(users)
        pick = rng.random()
        if pick < 0.35 and codes:
            code = rng.choice(codes)[0]
        elif pick < 0.45:
            code = rng.choice(("x" * 100, "x" * 101, E100, E101))
        else:
            code = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 5)))
        vol = rng.choice((None, [], [999_999], [1_000_000], [500_000, 499_999], [M64, M64], [3, 1_000_000]))
        out.append(case("seeded %03d" % n, rng.choice((0, 0, 1)), user, code, quota=rng.choice((0, 1, M64)),
                        volumes=vol, ledger=rng.choice(("deque", "tree")), lhead=rng.randint(0, 3), refs=refs,
                        ref_repr=rng.choice(("deque", "tree")), codes=codes,
                        code_repr=rng.choice(("deque", "deque", "tree")), chead=rng.randint(0, 7)))
    return out


CASES = hand_cases() + seeded_cases()


# ---------------------------------------------------------------- machine state

class Run:
    def __init__(self, image, c, patches=None):
        self.c = c
        self.trace = []
        m = x.Machine(image, patches)
        m.real = frozenset(REAL)
        mem = m.memory
        mem.reset(USED)
        self.m, self.mem = m, mem
        self.brk = NODE_BASE
        self.live = {}  # parent-visible String buffers: ptr -> size
        for k, slot in enumerate(SLOTS):
            mem.statics[slot] = x.MARK_BASE + 0x100 * (k + 1)
        hooks = (self.on_malloc, self.on_free, self.on_memcpy, self.on_memmove, self.on_memcmp, self.on_overflow,
                 self.on_index_panic, self.on_alloc_error)
        m.slots.update({x.MARK_BASE + 0x100 * (k + 1): hook for k, hook in enumerate(hooks)})
        m.calls.update({USER_LOOKUP: self.on_user, LEDGER_NEXT: self.on_ledger_next, REF_ENTRY: self.on_ref_entry,
                        CODE_ENTRY: self.on_code_entry, REF_DEQUE_INSERT: self.on_ref_deque_insert,
                        REF_TREE_INSERT: self.on_ref_tree_insert, CODE_DEQUE_INSERT: self.on_code_deque_insert,
                        CODE_TREE_INSERT: self.on_code_tree_insert, TREE_REMOVE: self.on_tree_remove,
                        TREE_COLLECT: self.on_tree_collect, TREE_DRAIN: self.on_tree_drain})
        mem.put_bytes(TRACKER, bytes(0x300))
        mem.put_bytes(USER_AT, c["user"])
        self.code = c["code"].encode()
        mem.put_bytes(CODE_AT, self.code or b"\0")
        self.lay_ledger()
        self.ref_at = {}
        self.lay_refs()
        self.lay_codes([(k.encode(), self.string(k.encode()), o) for k, o in sorted(c["codes"], key=lambda e: e[0].encode())],
                       c["code_repr"], c["chead"])
        self.frozen = {USER_AT: mem.bytes_at(USER_AT, 20), CODE_AT: mem.bytes_at(CODE_AT, max(1, len(self.code))),
                       ROW: mem.bytes_at(ROW, 0x100)}
        self.ledger_state = None
        self.ref_vacant = self.code_vacant = None

    # -- helpers
    def alloc(self, size, align=16):
        ptr = (self.brk + align - 1) & ~(align - 1)
        self.brk = ptr + max(size, 1)
        require(self.brk < H + USED, "heap budget")
        return ptr

    def string(self, data):
        """An owned String (cap, ptr, len) for `data`; the buffer is tracked as live."""
        if not data:
            return (0, 1, 0)
        ptr = self.alloc(len(data), 1)
        self.mem.put_bytes(ptr, data)
        self.live[ptr] = len(data)
        return (len(data), ptr, len(data))

    def read_string(self, at):
        cap, ptr, length = (self.mem.read(at + 8 * k, 8) for k in range(3))
        require(cap >= length, "string cap below len at %#x" % at)
        require(length == 0 or self.live.get(ptr) == cap, "string buffer is not live at %#x" % at)
        return self.mem.bytes_at(ptr, length) if length else b"", (cap, ptr, length)

    def put_string(self, at, s):
        for k, v in enumerate(s):
            self.mem.write(at + 8 * k, 8, v)

    def words(self, at, n):
        return tuple(self.mem.read(at + 8 * k, 8) for k in range(n))

    def r(self, reg):
        return self.m.regs[reg]

    # -- ledger
    def lay_ledger(self):
        c, mem = self.c, self.mem
        mem.put_bytes(ROW, bytes([0xEE]) * 0x100)
        vols = c["volumes"]
        if vols is None:
            return
        if c["ledger"] == "deque":
            cap = len(vols) + 3
            head = c["lhead"] % cap if cap else 0
            buf = self.alloc(cap * 0x38)
            mem.put_bytes(buf, bytes([0xCC]) * cap * 0x38)
            for i, v in enumerate(vols):
                at = buf + ((head + i) % cap) * 0x38
                mem.write(at, 8, 100 + i)
                mem.write(at + 8, 8, v)
            for off, v in ((0xA0, cap), (0xA8, buf), (0xB0, head), (0xB8, len(vols))):
                mem.write(ROW + off, 8, v)
        else:
            root = LEDGER_ROOT if vols else 0
            for off, v in ((0xA0, MIN), (0xA8, root), (0xB0, 1 if vols else 0), (0xB8, len(vols))):
                mem.write(ROW + off, 8, v)
            for i, v in enumerate(vols):
                mem.write(LEDGER_ITEMS + 16 * i, 8, 100 + i)
                mem.write(LEDGER_ITEMS + 16 * i + 8, 8, v)

    def on_user(self, m):
        require(self.r(x.RDI) == TRACKER + 0xB0, "user lookup map")
        require(self.mem.bytes_at(self.r(x.RSI), 20) == self.c["user"], "user lookup key")
        self.trace.append("user")
        m.regs[x.RAX] = 0 if self.c["volumes"] is None else ROW

    def on_ledger_next(self, m):
        state = self.r(x.RDI)
        vols = self.c["volumes"]
        if self.ledger_state is None:
            root = LEDGER_ROOT if vols else 0
            require(self.words(state, 8)[:1] == ((1 if root else 0),), "iterator front tag")
            require(self.words(state + 0x10, 2) == (root, 1 if vols else 0), "iterator front root")
            require(self.mem.read(state + 0x40, 8) == len(vols), "iterator length")
            self.ledger_state = [state, 0]
        require(self.ledger_state[0] == state, "one iterator")
        i = self.ledger_state[1]
        if i < len(vols):
            m.regs[x.RAX] = LEDGER_ITEMS + 16 * i
            m.regs[x.RDX] = LEDGER_ITEMS + 16 * i + 8
            self.ledger_state[1] += 1
        else:
            m.regs[x.RAX] = 0
        m.keep_rdx = True
        self.trace.append("next")

    def on_overflow(self, m):
        require(self.r(x.RDI) == 0 and self.r(x.RSI) == OVERFLOW_LOCATION, "overflow reporter arguments")
        self.trace.append("overflow")

    # -- referrers
    def record_bytes(self, code_string, remaining, bucket, quota, salt):
        history = (salt, 0x4, 0x10 + salt, salt * 3)  # opaque, must survive untouched
        return struct.pack("<3Q4Q3Q", *code_string, *history, remaining, bucket, quota)

    def lay_refs(self):
        c = self.c
        entries = sorted(c["refs"], key=lambda r: r[0])
        recs = []
        for i, (u, code, remaining, bucket, quota) in enumerate(entries):
            recs.append((u, self.record_bytes(self.string(code.encode()), remaining, bucket, quota, 0x700 + i)))
        if c["ref_repr"] == "deque":
            self.mem.write(REF_AT, 8, 0)
            self.lay_ref_deque(recs, head=len(recs) // 2)
        else:
            self.mem.write(REF_AT, 8, MIN)
            for i, (u, rec) in enumerate(recs):
                self.place_tree_record(u, rec, i % 11)

    def lay_ref_deque(self, recs, head):
        cap = len(recs) + 2
        head %= cap
        buf = self.alloc(cap * 0x68)
        self.mem.put_bytes(buf, bytes([0xCC]) * cap * 0x68)
        self.ref_at = {}
        for i, (u, rec) in enumerate(recs):
            at = buf + ((head + i) % cap) * 0x68
            self.mem.put_bytes(at, u + b"\xdd" * 4 + rec)
            self.ref_at[u] = at + 0x18
        for k, v in enumerate((cap, buf, head, len(recs))):
            self.mem.write(REF_AT + 8 * k, 8, v)

    def place_tree_record(self, u, rec, idx):
        node = self.alloc(0x50 * 11)
        self.mem.put_bytes(node + 0x50 * idx, rec)
        self.ref_at[u] = node + 0x50 * idx
        self.ref_node = {**getattr(self, "ref_node", {}), u: (node, idx)}

    def ref_records(self):
        """(user, record bytes) in key order, read back from memory."""
        if self.c["ref_repr"] == "deque":
            cap, buf, head, n = self.words(REF_AT, 4)
            out = []
            for i in range(n):
                at = buf + ((head + i) % cap) * 0x68
                out.append((self.mem.bytes_at(at, 20), at + 0x18))
            require([u for u, _ in out] == sorted(u for u, _ in out), "referrer deque order")
            return out
        return sorted(self.ref_at.items())

    def on_ref_entry(self, m):
        out = self.r(x.RDI)
        require(self.r(x.RSI) == REF_AT, "referrer entry map")
        user = self.mem.bytes_at(self.r(x.RDX), 20)
        require(user == self.c["user"], "referrer entry key")
        self.trace.append("ref-entry")
        self.mem.put_bytes(out, bytes(0x40))
        recs = self.ref_records()
        users = [u for u, _ in recs]
        if user in users:
            self.mem.write(out, 4, 1)
            if self.c["ref_repr"] == "deque":
                self.mem.write(out + 0x10, 8, REF_AT)
                self.mem.write(out + 0x18, 8, users.index(user))
            else:
                node, idx = self.ref_node[user]
                self.mem.write(out + 8, 8, node)
                self.mem.write(out + 0x18, 8, idx)
            return
        idx = sum(u < user for u in users)
        if self.c["ref_repr"] == "deque":
            self.mem.write(out + 0x10, 8, REF_AT)
            self.mem.write(out + 0x18, 8, idx)
            self.mem.put_bytes(out + 0x20, user)
        else:
            self.mem.write(out + 8, 8, VACANT_MAGIC)
            self.mem.write(out + 0x10, 8, REF_AT)
            self.mem.write(out + 0x18, 8, idx)
            self.mem.put_bytes(out + 0x20, user)
        self.ref_vacant = (idx, self.mem.bytes_at(out + 8, 0x38))

    def on_ref_deque_insert(self, m):
        require(self.c["ref_repr"] == "deque" and self.r(x.RDI) == REF_AT, "referrer deque insert map")
        require(self.ref_vacant is not None, "referrer insert after a vacant entry")
        idx, _ = self.ref_vacant
        require(self.r(x.RSI) == idx, "referrer deque insert index")
        elem = self.mem.bytes_at(self.r(x.RDX), 0x68)
        require(elem[:20] == self.c["user"], "referrer deque insert key")
        self.trace.append("ref-insert")
        recs = [(u, self.mem.bytes_at(at, 0x50)) for u, at in self.ref_records()]
        recs.insert(idx, (elem[:20], elem[0x18:]))
        self.lay_ref_deque(recs, head=0)

    def on_ref_tree_insert(self, m):
        require(self.c["ref_repr"] == "tree", "referrer tree insert representation")
        require(self.ref_vacant is not None, "referrer insert after a vacant entry")
        _, vacant = self.ref_vacant
        require(self.mem.bytes_at(self.r(x.RSI), 0x38) == vacant, "referrer tree insert takes the vacant entry")
        out = self.r(x.RDI)
        self.trace.append("ref-insert")
        self.place_tree_record(self.c["user"], self.mem.bytes_at(self.r(x.RDX), 0x50), len(self.ref_at) % 11)
        self.mem.write(out, 8, 1)
        self.mem.write(out + 8, 8, self.ref_at[self.c["user"]])

    # -- code index
    def lay_codes(self, entries, repr_, head):
        """entries: sorted (key bytes, String words, owner)."""
        if repr_ == "deque":
            cap = len(entries) + 3
            head %= cap
            buf = self.alloc(cap * 0x30)
            self.mem.put_bytes(buf, bytes([0xCC]) * cap * 0x30)
            for i, (_, s, owner) in enumerate(entries):
                at = buf + ((head + i) % cap) * 0x30
                self.put_string(at, s)
                self.mem.put_bytes(at + 0x18, owner)
            for k, v in enumerate((cap, buf, head, len(entries))):
                self.mem.write(CODES_AT + 8 * k, 8, v)
        else:
            root, height = self.build_tree(entries)
            for k, v in enumerate((MIN, root, height, len(entries))):
                self.mem.write(CODES_AT + 8 * k, 8, v)

    def node(self, entries, children=()):
        at = self.alloc(0x250 if children else 0x1F0, 8)
        self.mem.put_bytes(at, bytes(0x250 if children else 0x1F0))
        for i, (_, s, owner) in enumerate(entries):
            self.put_string(at + 8 + 0x18 * i, s)
            self.mem.put_bytes(at + 0x110 + 0x14 * i, owner)
        self.mem.write(at + 0x1EE, 2, len(entries))
        for i, child in enumerate(children):
            self.mem.write(at + 0x1F0 + 8 * i, 8, child)
            self.mem.write(child, 8, at)
            self.mem.write(child + 0x1EC, 2, i)
        return at

    def build_tree(self, entries):
        n = len(entries)
        require(n <= 143, "tree size")
        if n <= 11:
            return self.node(entries), 0
        leaves = -(-(n + 1) // 12)
        rest = n - (leaves - 1)
        sizes = [rest // leaves + (i < rest % leaves) for i in range(leaves)]
        children, seps, at = [], [], 0
        for i, size in enumerate(sizes):
            children.append(self.node(entries[at:at + size]))
            at += size
            if i + 1 < leaves:
                seps.append(entries[at])
                at += 1
        return self.node(seps, children), 1

    def walk(self, node, height, out):
        n = self.mem.read(node + 0x1EE, 2)
        for i in range(n + 1):
            if height:
                self.walk(self.mem.read(node + 0x1F0 + 8 * i, 8), height - 1, out)
            if i < n:
                key, s = self.read_string(node + 8 + 0x18 * i)
                out.append((key, s, self.mem.bytes_at(node + 0x110 + 0x14 * i, 20), node + 0x110 + 0x14 * i))

    def code_entries(self):
        """(key, String words, owner, value address) in order, read back from memory."""
        tag, a, b, n = self.words(CODES_AT, 4)
        out = []
        if tag == MIN:
            if a:
                self.walk(a, b, out)
            require(len(out) == n, "tree length")
        else:
            cap, buf, head = tag, a, b
            require(n <= cap and head < max(cap, 1), "deque shape")
            for i in range(n):
                at = buf + ((head + i) % cap) * 0x30
                key, s = self.read_string(at)
                out.append((key, s, self.mem.bytes_at(at + 0x18, 20), at + 0x18))
        keys = [e[0] for e in out]
        require(keys == sorted(set(keys)), "code index order")
        return out

    def on_code_entry(self, m):
        out = self.r(x.RDI)
        require(self.r(x.RSI) == CODES_AT, "code entry map")
        key, s = self.read_string(self.r(x.RDX))
        require(key == self.code and s[0] == len(self.code), "code entry key is an exact-capacity copy")
        self.trace.append("code-entry")
        entries = self.code_entries()
        keys = [e[0] for e in entries]
        tree = self.mem.read(CODES_AT, 8) == MIN
        self.mem.put_bytes(out, bytes(0x38))
        if key in keys:
            if s[2]:
                del self.live[s[1]]  # the entry drops the probe key
            self.mem.write(out, 8, MIN + 1)
            value = entries[keys.index(key)][3]
            if tree:
                # the occupied handle: node at +8, slot at +0x18 (value = node + 0x110 + 0x14 * slot)
                slot = 0
                self.mem.write(out + 8, 8, value - 0x110)
                self.mem.write(out + 0x18, 8, slot)
            else:
                self.mem.write(out + 0x10, 8, CODES_AT)
                self.mem.write(out + 0x18, 8, keys.index(key))
            self.code_occupied = value
            return
        idx = sum(k < key for k in keys)
        if tree:
            self.put_string(out, s)
            for k, v in enumerate((CODES_AT + 8, VACANT_MAGIC, idx, 0)):
                self.mem.write(out + 0x18 + 8 * k, 8, v)
        else:
            self.mem.write(out, 8, MIN)
            self.put_string(out + 8, s)
            self.mem.write(out + 0x20, 8, CODES_AT)
            self.mem.write(out + 0x28, 8, idx)
        self.code_vacant = (idx, self.mem.bytes_at(out, 0x38))

    def insert_code(self, idx, key, s, owner):
        entries = [(k, w, o) for k, w, o, _ in self.code_entries()]
        require(idx == sum(k < key for k, _, _ in entries) and key not in [k for k, _, _ in entries], "insert slot")
        entries.insert(idx, (key, s, owner))
        tree = self.mem.read(CODES_AT, 8) == MIN
        self.lay_codes(entries, "tree" if tree else "deque", 0)

    def on_code_deque_insert(self, m):
        require(self.r(x.RDI) == CODES_AT, "code deque insert map")
        require(self.code_vacant is not None, "code insert after a vacant entry")
        idx, _ = self.code_vacant
        require(self.r(x.RSI) == idx, "code deque insert index")
        key, s = self.read_string(self.r(x.RDX))
        owner = self.mem.bytes_at(self.r(x.RDX) + 0x18, 20)
        require(key == self.code and owner == self.c["user"], "code deque insert element")
        self.trace.append("code-insert")
        self.insert_code(idx, key, s, owner)

    def on_code_tree_insert(self, m):
        require(self.code_vacant is not None, "code insert after a vacant entry")
        idx, vacant = self.code_vacant
        require(self.mem.bytes_at(self.r(x.RSI), 0x38) == vacant, "code tree insert takes the vacant entry")
        owner = self.mem.bytes_at(self.r(x.RDX), 20)
        require(owner == self.c["user"], "code tree insert value")
        key, s = self.read_string(self.r(x.RSI))
        self.trace.append("code-insert")
        self.insert_code(idx, key, s, owner)
        self.mem.write(self.r(x.RDI), 8, 1)

    def on_tree_remove(self, m):
        require(self.r(x.RSI) == CODES_AT + 8 and self.mem.read(CODES_AT, 8) == MIN, "tree removal map")
        key, _ = self.read_string(self.r(x.RDX))
        entries = [(k, w, o) for k, w, o, _ in self.code_entries()]
        out = self.r(x.RDI)
        self.trace.append("tree-remove")
        hit = [e for e in entries if e[0] == key]
        if hit:
            if hit[0][1][2]:
                del self.live[hit[0][1][1]]  # the removed key is dropped
            entries.remove(hit[0])
            self.mem.write(out, 1, 1)
            self.mem.put_bytes(out + 1, hit[0][2])
        else:
            self.mem.write(out, 1, 0)
        self.lay_codes(entries, "tree", 0)

    def on_tree_collect(self, m):
        it = self.r(x.RSI)
        tag, a, b, n = self.words(CODES_AT, 4)
        require(self.mem.read(it, 8) == 1 and self.words(it + 0x10, 2) == (self.collect_root, self.collect_height),
                "collect takes the detached root")
        require(self.mem.read(it + 0x40, 8) == self.collect_len, "collect length")
        entries = self.collect_entries
        cap = len(entries)
        buf = self.alloc(max(cap, 1) * 0x30, 8) if cap else 8
        for i, (_, s, owner, _) in enumerate(entries):
            self.put_string(buf + 0x30 * i, s)
            self.mem.put_bytes(buf + 0x30 * i + 0x18, owner)
        out = self.r(x.RDI)
        for k, v in enumerate((cap, buf, cap)):
            self.mem.write(out + 8 * k, 8, v)
        self.trace.append("tree-collect")

    def on_tree_drain(self, m):
        it = self.r(x.RSI)
        require(self.mem.read(it, 8) == 0 and self.mem.read(it + 0x40, 8) == 0, "drain of the emptied root")
        self.mem.write(self.r(x.RDI), 8, 0)
        self.trace.append("tree-drain")

    # -- slots
    def on_malloc(self, m):
        size = self.r(x.RDI)
        require(0 < size <= 0x1000, "malloc size")
        ptr = self.alloc(size, 1)
        self.live[ptr] = size
        m.regs[x.RAX] = ptr

    def on_free(self, m):
        ptr, size = self.r(x.RDI), self.r(x.RSI)
        require(self.live.get(ptr) == size and self.r(x.RDX) & x.MASK[4] == 0, "sdallocx of a live buffer")
        del self.live[ptr]
        self.trace.append("free")

    def on_memcpy(self, m):
        dst, src, n = self.r(x.RDI), self.r(x.RSI), self.r(x.RDX)
        if n:
            self.mem.put_bytes(dst, self.mem.bytes_at(src, n))
        m.regs[x.RAX] = dst

    on_memmove = on_memcpy

    def on_memcmp(self, m):
        n = self.r(x.RDX)
        a = self.mem.bytes_at(self.r(x.RDI), n) if n else b""
        b = self.mem.bytes_at(self.r(x.RSI), n) if n else b""
        m.regs[x.RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)

    def on_index_panic(self, m):
        raise x.Panicked("index out of bounds")

    def on_alloc_error(self, m):
        raise x.Panicked("allocation error")

    # -- run
    def run(self):
        tag, root, height, n = self.words(CODES_AT, 4)
        if tag == MIN:  # what a later collect must see: the root detached by 0x3c19c7b
            self.collect_root, self.collect_height, self.collect_len = root, height, None
        args = {x.RDI: OUT, x.RSI: TRACKER, x.RDX: USER_AT, x.RCX: CODE_AT, x.R8: len(self.code),
                x.R9: self.c["quota"]}
        self.m.memory.write(OUT, 8, 0)
        orig_remove = self.on_tree_remove

        def remove_then_snapshot(m):
            orig_remove(m)
            t, r, h, k = self.words(CODES_AT, 4)
            self.collect_root, self.collect_height, self.collect_len = r, h, k
            self.collect_entries = self.code_entries()
        self.m.calls[TREE_REMOVE] = remove_then_snapshot
        if tag == MIN:
            self.collect_len = n
            self.collect_entries = self.code_entries()
        require(self.m.run(START, args, stack=(self.c["mode"],)) == OUT, "returns the status pointer")
        for at, data in self.frozen.items():
            require(self.mem.bytes_at(at, len(data)) == data, "input at %#x is not written" % at)
        codes = self.code_entries()
        tag = self.mem.read(CODES_AT, 8)
        refs = []
        for u, at in self.ref_records():
            code, s = self.read_string(at)
            refs.append((u, code, self.words(at + 0x18, 4), *self.words(at + 0x38, 3)))
        owned = {s[1] for _, s, _, _ in codes if s[2]} | {self.words(at, 2)[1] for _, at in self.ref_records()
                                                         if self.mem.read(at + 0x10, 8)}
        require(set(self.live) == owned, "every live String buffer is owned exactly by the final state")
        return {"status": self.mem.read(OUT, 2), "trace": tuple(self.trace),
                "codes": tuple((k, o) for k, _, o, _ in codes),
                "code_repr": "tree" if tag == MIN else "deque:%d" % self.mem.read(CODES_AT + 0x10, 8),
                "refs": tuple(refs)}


def run_cases(image, cases, patches=None):
    results, seen = [], set()
    for c in cases:
        run = Run(image, c, patches)
        try:
            result = run.run()
        except (x.Halt, x.Panicked, ValueError, x.EvidenceError, KeyError, AttributeError) as error:
            result = ("stopped", type(error).__name__, str(error))
        results.append(result)
        seen |= run.m.seen
    return results, seen


# ---------------------------------------------------------------- static facts and controls

CONTROLS = [
    (0x3C193FA, 0x74, 0x75, "mode test inverted"),
    (0x3C193FF, 0x64, 0x65, "modify length limit 101"),
    (0x3C1961D, 0x40, 0x41, "volume threshold 1,000,001"),
    (0x3C19621, 0x73, 0x77, "volume threshold strict"),
    (0x3C195D9, 0x72, 0x73, "saturating-add carry test inverted"),
    (0x3C19639, 0x64, 0x63, "register length limit 99"),
    (0x3C19646, 0x76, 0x72, "register length limit exclusive"),
    (0x3C19672, 0x74, 0x75, "already-registered test inverted"),
    (0x3C196FA, 0x75, 0x74, "occupied-code test inverted"),
    (0x3C19970, 0x84, 0x85, "owner comparison inverted"),
    (0x3C19C5E, 0x20, 0x21, "tree conversion threshold 33"),
    (0x3C19D60, 0x83, 0x82, "deque removal side inverted"),
    (0x3C1A113, 0x48, 0x40, "quota written to the bucket slot"),
    (0x3C1A117, 0x40, 0x38, "bucket reset hits the remaining slot"),
]


def raw(image, va, count):
    at = image.offset(va)
    return bytes(image.blob[at:at + count])


def static_facts(image):
    facts = []
    require(image.exact_fde(START) == (START, END), "register_referrer FDE")
    facts.append("FDE %#x..%#x (%d B)" % (START, END, END - START))
    for fn in (USER_LOOKUP, LEDGER_NEXT, REF_ENTRY, CODE_ENTRY, CODE_SEARCH, OLD_SEARCH, WRAP_COPY, TREE_REMOVE,
               TREE_COLLECT, TREE_DRAIN, REF_DEQUE_INSERT, REF_TREE_INSERT, CODE_DEQUE_INSERT, CODE_TREE_INSERT):
        start, end = image.exact_fde(fn)
        facts.append("callee FDE %#x..%#x" % (start, end))
    relative = image.relative()
    require(relative.get(SLOT_MALLOC) == 0x6355830 and relative.get(SLOT_FREE) == 0x635DE30, "allocator slots")
    require(relative.get(SLOT_OVERFLOW) == 0x4524E40, "overflow reporter slot")
    path, line, column = image.location(OVERFLOW_LOCATION, relative)
    require((path, line, column) == ("l1/src/qtys/impl_ntl.rs", 682, 1), "overflow Location")
    facts.append("overflow reporter slot %#x -> 0x4524e40, Location %s:%d:%d" % (SLOT_OVERFLOW, path, line, column))
    path, line, column = image.location(INDEX_LOCATION, relative)
    require(path.endswith("l1_map/entry.rs") and (line, column) == (64, 17), "index panic Location")
    require(raw(image, 0x7C624D, 20) == b"Out of bounds access", "index panic text")
    facts.append("bounds panic 'Out of bounds access' at %s:%d:%d" % (path, line, column))
    glob = {slot: sym for slot, kind, _, sym in image.relocations() if kind == 6}
    for slot in (SLOT_MEMCPY, SLOT_MEMMOVE, SLOT_MEMCMP):
        require(slot in glob, "GLOB_DAT slot %#x" % slot)
    for va, text in ((0x3C1961A, "48 81 fb 40 42 0f 00"), (0x3C193FC, "49 83 fc 64"), (0x3C19636, "49 83 fc 64"),
                     (0x3C19C5B, "48 83 f8 20"), (0x3C1A110, "49 89 5d 48"), (0x3C1A114, "49 c7 45 40 00 00 00 00"),
                     (0x3C1A11C, "66 c7 45 00 a2 01")):
        require(raw(image, va, len(bytes.fromhex(text))) == bytes.fromhex(text), "bytes at %#x" % va)
        facts.append("%#x %s" % (va, text))
    return facts


# ---------------------------------------------------------------- vectors

def h(data):
    return "x" + data.hex()


def tsv(results):
    lines = ["# RE-004-i3913-register-referrer-emulation: node #115 0x3c193d0 interpreted by verify.py",
             "# case: label, mode byte, user, code (x+hex), quota, volumes (- = no row, comma list), "
             "referrers before (user/code/remaining/bucket/quota ;), codes before (code/owner ;), "
             "status, referrers after, codes after"]
    for c, res in zip(CASES, results):
        vols = "-" if c["volumes"] is None else ",".join(str(v) for v in c["volumes"])
        before_refs = ";".join("%s/%s/%d/%d/%d" % (u.hex(), h(code.encode()), rem, b, q)
                               for u, code, rem, b, q in sorted(c["refs"]))
        before_codes = ";".join("%s/%s" % (h(k.encode()), o.hex()) for k, o in sorted(c["codes"], key=lambda e: e[0].encode()))
        after_refs = ";".join("%s/%s/%d/%d/%d" % (u.hex(), h(code), rem, b, q) for u, code, _, rem, b, q in res["refs"])
        after_codes = ";".join("%s/%s" % (h(k), o.hex()) for k, o in res["codes"])
        lines.append("\t".join(["case", c["label"], str(c["mode"]), c["user"].hex(), h(c["code"].encode()),
                                str(c["quota"]), vols, before_refs or "-", before_codes or "-", "%x" % res["status"],
                                after_refs or "-", after_codes or "-"]))
    return "\n".join(lines) + "\n"


def check_invariants(c, res):
    label = c["label"]
    require(isinstance(res, dict), "%s: %s" % (label, res))
    require(res["status"] in (0x1A2, 0xA4, 0xA7, 0xA8, 0xA9), "%s: status %#x" % (label, res["status"]))
    before = {u: (code, rem, b, q) for u, code, rem, b, q in c["refs"]}
    for i, (u, code, history, rem, b, q) in enumerate(res["refs"]):
        if u in before:
            old = before[u]
            salt = 0x700 + sorted(before).index(u)
            require(history == (salt, 0x4, 0x10 + salt, salt * 3), "%s: history words preserved" % label)
            require(rem == old[1], "%s: remaining preserved" % label)
        else:
            require(history == (0, 4, 0, 0) and (rem, b) == (0, 0), "%s: new record defaults" % label)
    if res["status"] != 0x1A2:
        require(sorted((k.encode(), o) for k, o in c["codes"]) == list(res["codes"]), "%s: refusal keeps codes" % label)


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    facts = static_facts(image)
    results, seen = run_cases(image, CASES)
    for c, res in zip(CASES, results):
        check_invariants(c, res)
    body = x.decode_range(image, START, END)
    covered = sum(row.va in seen for row in body)
    detected = []
    hand = hand_cases()
    base, _ = run_cases(image, hand)
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x" % address)
        mutated, _ = run_cases(image, hand, {address: replacement})
        require(mutated != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(results)
    path = HERE / "vectors.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "vectors.tsv differs from the interpreted cases")
    statuses = {}
    for res in results:
        statuses["%#x" % res["status"]] = statuses.get("%#x" % res["status"], 0) + 1
    traces = {}
    for res in results:
        for item in set(res["trace"]):
            traces[item] = traces.get(item, 0) + 1
    unseen = [row.va for row in body if row.va not in seen]
    return {
        "target_sha256": SHA,
        "function": "%#x..%#x" % (START, END),
        "instructions": len(body),
        "interpreted_instructions": covered,
        "uninterpreted_ranges": ranges(unseen, body),
        "cases": len(CASES),
        "hand_cases": len(hand),
        "statuses": dict(sorted(statuses.items())),
        "cases_with_hook": dict(sorted(traces.items())),
        "real_callees": ["%#x" % fn for fn in REAL],
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "controls": detected,
        "static_facts": facts,
        "outputs_sha256": hashlib.sha256(repr(results).encode()).hexdigest(),
        "vectors_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


def ranges(vas, body):
    order = {row.va: i for i, row in enumerate(body)}
    out, run = [], []
    for va in vas:
        if run and order[va] == order[run[-1]] + 1:
            run.append(va)
        else:
            if run:
                out.append(run)
            run = [va]
    if run:
        out.append(run)
    return ["%#x..%#x (%d)" % (r[0], r[-1], len(r)) for r in out]


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
