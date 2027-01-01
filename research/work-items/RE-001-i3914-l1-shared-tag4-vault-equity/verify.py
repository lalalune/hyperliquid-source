"""RE-001 #3914: node #115 sweep valuation tag 4 executed end to end on target bytes (vault follower equities).

The node binary is never executed. tools/x86_115.py interprets, from the pinned ELF, the dispatcher 0x2c32960 (tag 4),
the collector 0x23659e0 it calls, the B-tree iterator 0x2390bf0, the RawVec grow 0x231e050 and, for every element, the
closure behind R_X86_64_RELATIVE slot 0x64e5070, which is Vault::follower_equity_projection 0x44ab020 (and the
VecDeque binary search 0x45578e0 it calls). Hooks remain only for leaves: the vault amount lookup 0x44a9430, memcmp,
the allocator slots, finish_grow 0x231dc90, the overflow diagnostic, the error drop 0x44e0810 and the panic slots.

    python3 -B research/work-items/RE-001-i3914-l1-shared-tag4-vault-equity/verify.py [--write]

--write regenerates records.json and src/l1-shared/tests/sweep_tag4_vaults_vectors.tsv.
"""
import hashlib
import json
import math
import random
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402
from x86_115 import (R8, R9, RAX, RCX, RDI, RDX, RSI, HEAP_BASE, Halt, Machine, Panicked,  # noqa: E402
                     load_image)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DISPATCH = 0x2c32960
FDES = {  # name: (start, end) of the exact FDE
    "dispatcher": (0x2c32960, 0x2c3323d), "collector": (0x23659e0, 0x2365dae), "btree_next": (0x2390bf0, 0x2390e0f),
    "grow": (0x231e050, 0x231e0de), "projection": (0x44ab020, 0x44ab49b), "deque_search": (0x45578e0, 0x4557acc),
}
REAL = frozenset(FDES[k][0] for k in ("collector", "btree_next", "grow", "projection", "deque_search"))
EXECUTED_SCOPE = ("collector", "btree_next", "grow")   # coverage is reported for these bodies
SLOTS = {  # name: (R_X86_64_RELATIVE slot, its addend)
    "closure": (0x64e5070, 0x44ab020), "alloc": (0x64df480, 0x6355830), "alloc_error": (0x64df498, 0x141e264),
    "dealloc": (0x64df4a0, 0x635de30), "diag": (0x64e4ea8, 0x4524e40), "unwrap": (0x64df6a0, 0x1680c30),
    "none": (0x64df830, 0x1680c10), "neg": (0x64e00c0, 0x1681de0),
}
MEMCMP_GOT = 0x64dfb50                  # R_X86_64_GLOB_DAT memcmp
AMOUNT, ERRDROP, FINISH_GROW = 0x44a9430, 0x44e0810, 0x231dc90
COLLECT_CALLERS = {0x2b80e80, 0x2c32960}
LOC_UNSIGNED, LOC_VAULT, LOC_UNWRAP, LOC_CH0 = 0x644d5f0, 0x648b9c0, 0x6432f58, 0x648b990
BYPASS = 0x28f5c28f5c28f5c              # u64::MAX / 100
LIMIT = 0x147ae147ae147ae               # i64::MAX / 100
MIN, MAX, UMAX = -(1 << 63), (1 << 63) - 1, (1 << 64) - 1
M64 = UMAX
VECTORS = ROOT / "src/l1-shared/tests/sweep_tag4_vaults_vectors.tsv"

CTX = HEAP_BASE + 0x1000
KEY = HEAP_BASE + 0x100
DEX0 = HEAP_BASE + 0x8000
ARENA = HEAP_BASE + 0x10000
USED = 0x300000
HOOKBASE = 0xC0DE0000
ELEM = 0xd0                             # (key, Vault) ring element; the Vault starts at +0x18
VAL = 0xb8                              # Vault size (B-tree value stride)


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def s64(x):
    x &= M64
    return x - (1 << 64) if x >> 63 else x


def f2b(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def b2f(b):
    return struct.unpack("<d", struct.pack("<Q", b))[0]


def addr(n):
    return n.to_bytes(20, "big")


# ---------------------------------------------------------------------------------------------- model (independent)

class Panic(Exception):
    pass


def to_i64(x):
    if not math.isfinite(x):
        return 0
    if x >= 2.0 ** 63:
        return MAX
    if x < -2.0 ** 63:
        return MIN
    return int(x)


def projection(vault, user, amounts, lookups):
    """Follower equity of `user` in one vault: 0 for a non-follower, else max(0, share * equity)."""
    shares = dict(vault["followers"])
    if user not in shares:
        return 0, 0
    order = [vault["addr"]] + (sorted(vault["children"]) if vault["mode"] == 2 else [])
    if len(set(order)) != len(order):
        raise ValueError("duplicate vault in projection order")
    lookups.extend(order)
    total, overflows = amounts[order[0]], 0
    for child in order[1:]:
        total += amounts[child]
        if not MIN <= total <= MAX:
            overflows += 1
            total = MAX if total > 0 else MIN
    return max(0, to_i64(b2f(shares[user]) * float(total))), overflows


def scaled(value, rate):
    n = to_i64(float(value) * rate)
    if n == MIN:
        raise Panic("neg")
    return max(-LIMIT, min(LIMIT, n))


def model(case):
    """(outcome, tag-4 diagnostics, projection overflows, amount lookups, values)."""
    if case["n"] == 0:
        return ("panic", "unwrap"), None, 0, [], []
    lookups, values, povf = [], [], 0
    for v in case["vaults"]:
        p, o = projection(v, case["user"], case["amounts"], lookups)
        values.append(p)
        povf += o
    acc, diags = 0, 0
    try:
        for v in values:
            acc += v if v > BYPASS else max(scaled(v, case["rate"]), 0)
            if acc > UMAX:
                diags += 1
                acc = UMAX
        if acc >> 63:
            raise Panic("unwrap")
    except Panic as p:
        return ("panic", str(p)), None, povf, lookups, values
    return ("ok", acc), diags, povf, lookups, values


# ---------------------------------------------------------------------------------------------- target facts

def callers_of(image, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    text_va, text = image.text_bytes()
    found = set()
    for opcode, kind in ((0xE8, "call"), (0xE9, "jmp")):
        at = text.find(bytes([opcode]))
        while at >= 0 and at + 5 <= len(text):
            disp = struct.unpack_from("<i", text, at + 1)[0]
            site = text_va + at
            if site + 5 + disp == target:
                try:
                    lo, hi = image.fde(site)
                except x86_115.EvidenceError:
                    lo = None
                if lo is not None:
                    code = bytes(image.blob[image.offset(lo):image.offset(hi)])
                    if any(i.address == site and i.mnemonic == kind for i in md.disasm(code, lo)):
                        found.add((site, lo))
            at = text.find(bytes([opcode]), at + 1)
    return sorted(found)


def facts(image):
    blob = image.blob
    require(digest(blob) == SHA, "wrong target")
    out = {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies = {}
    for name, (lo, hi) in FDES.items():
        require(image.exact_fde(lo) == (lo, hi), "FDE extent " + name)
        body = bytes(blob[image.offset(lo):image.offset(lo) + hi - lo])
        insns = list(md.disasm(body, lo))
        require(sum(i.size for i in insns) == len(body), "disassembly covers " + name)
        bodies[name] = insns
        out[name] = dict(fde=[hex(lo), hex(hi)], size=hi - lo, sha256=digest(body), instructions=len(insns))
    relative = image.relative()
    for name, (slot, target) in SLOTS.items():
        require(relative.get(slot) == target, "slot " + name)
    closure_slots = sorted(s for s, v in relative.items() if v == FDES["projection"][0])
    require(closure_slots == [SLOTS["closure"][0]], "0x44ab020 is named by exactly one RELATIVE slot")
    callers = callers_of(image, FDES["collector"][0])
    require({lo for _s, lo in callers} == COLLECT_CALLERS, "collector callers")
    locs = {hex(a): "%s:%d:%d" % image.location(a, relative) for a in (LOC_UNSIGNED, LOC_VAULT, LOC_UNWRAP, LOC_CH0)}
    return dict(target_sha256=SHA, fdes=out, slots={k: [hex(s), hex(t)] for k, (s, t) in SLOTS.items()},
                closure_slot_is_unique=True, memcmp_got=hex(MEMCMP_GOT),
                collector_callers=[dict(site=hex(s), fde=hex(lo)) for s, lo in callers], locations=locs), bodies


# ---------------------------------------------------------------------------------------------- emulation

class Harness:
    def __init__(self, image, patches=None, statics=None):
        self.m = m = Machine(image, patches)
        m.real = REAL
        for i, (name, (slot, target)) in enumerate(SLOTS.items()):
            if name == "closure":
                m.memory.statics[slot] = target           # run the projection body itself
                continue
            hook = HOOKBASE + 0x100 * i
            m.memory.statics[slot] = hook
            m.slots[hook] = getattr(self, "h_" + name)
        m.memory.statics[MEMCMP_GOT] = HOOKBASE + 0x10000
        m.slots[HOOKBASE + 0x10000] = self.h_memcmp
        m.calls[AMOUNT] = self.h_amount
        m.calls[ERRDROP] = self.h_errdrop
        m.calls[FINISH_GROW] = self.h_finish_grow
        for va, value in (statics or {}).items():
            m.memory.statics[va] = value

    def rd(self, a, n=8):
        return self.m.memory.read(a, n)

    def wr(self, a, v, n=8):
        self.m.memory.write(a, n, v)

    def alloc(self, size):
        at = self.arena
        self.arena += (size + 15) & ~15
        require(self.arena <= HEAP_BASE + USED, "arena exhausted")
        return at

    # hooks ----------------------------------------------------------------------------------------------
    def h_alloc(self, m):
        size = m.regs[RDI]
        p = self.alloc(size)
        self.live[p] = size
        self.events.append(("alloc", size))
        m.regs[RAX] = p

    def h_alloc_error(self, m):
        raise Halt("alloc error")

    def h_dealloc(self, m):
        p, size = m.regs[RDI], m.regs[RSI]
        require(self.live.pop(p, None) == size, "dealloc of a live block with its size")
        self.events.append(("free", size))

    def h_finish_grow(self, m):
        r = m.regs
        out, old_cap, old_ptr, new_cap = r[RDI], r[RSI], r[RDX], r[RCX]
        require((r[R8], r[R9]) == (8, 8), "finish_grow layout of u64")
        require(self.live.get(old_ptr) == 8 * old_cap, "finish_grow old block")
        new = self.alloc(8 * new_cap)
        m.memory.copy(new, old_ptr, 8 * old_cap)
        del self.live[old_ptr]
        self.live[new] = 8 * new_cap
        self.events.append(("grow", old_cap, new_cap))
        self.wr(out, 0, 4)
        self.wr(out + 8, new)

    def h_memcmp(self, m):
        n = m.regs[RDX]
        a = m.memory.bytes_at(m.regs[RDI], n)
        b = m.memory.bytes_at(m.regs[RSI], n)
        res = next((x - y for x, y in zip(a, b) if x != y), 0)
        m.regs[RAX] = res & 0xFFFFFFFF

    def h_amount(self, m):
        caps = [self.rd(m.regs[RDI] + 8 * k) for k in range(3)]
        require(caps == [DEX0, CTX + 0x80, CTX + 0x670], "projection context is the dispatcher's capture triple")
        a = int.from_bytes(m.memory.bytes_at(m.regs[RSI], 20), "big")
        self.lookups.append(a)
        m.regs[RAX] = self.case["amounts"][a] & M64

    def h_diag(self, m):
        self.events.append(("diag", m.regs[RDI] & 0xFFFFFFFF, m.regs[RSI]))

    def h_errdrop(self, m):
        require(self.rd(m.regs[RDI], 2) == 0x156, "dropped error value 0x156")
        self.events.append(("errdrop",))

    def h_unwrap(self, m):
        self.events.append(("unwrap", m.regs[R8]))
        raise Panicked("unwrap")

    def h_none(self, m):
        raise Panicked("none")

    def h_neg(self, m):
        raise Panicked("neg")

    # memory builders ------------------------------------------------------------------------------------
    def set_node(self, keys):
        """BTreeSet<[u8; 20]> leaf: parent 0x0, keys 0x8, parent_idx 0xe4, len 0xe6 (as in the vaults packet)."""
        at = self.alloc(0x150)
        self.wr(at, 0)
        for i, k in enumerate(keys):
            self.m.memory.put_bytes(at + 8 + 20 * i, addr(k))
        self.wr(at + 0xe6, len(keys), 2)
        return at

    def follower_leaf(self, entries):
        """BTreeMap<[u8; 20], 48-byte follower> leaf: vals 0x0 (0x30 each), parent 0x210, keys 0x218, len 0x2f6."""
        at = self.alloc(0x360)
        self.wr(at + 0x210, 0)
        for i, (k, share) in enumerate(entries):
            self.wr(at + 0x30 * i, share)
            self.m.memory.put_bytes(at + 0x218 + 20 * i, addr(k))
        self.wr(at + 0x2f6, len(entries), 2)
        return at

    def write_vault(self, at, v):
        self.wr(at, v["mode"], 4)
        kids = sorted(v["children"])
        self.wr(at + 0x08, self.set_node(kids) if kids else 0)
        self.wr(at + 0x10, 0)
        self.wr(at + 0x18, len(kids))
        fol = sorted(v["followers"])
        if v["form"] == "b":
            self.wr(at + 0x50, 1 << 63)
            self.wr(at + 0x58, self.follower_leaf(fol) if fol else 0)
            self.wr(at + 0x60, 0)
        else:
            cap = max(1, len(fol))
            buf = self.alloc(72 * cap)
            for i, (k, share) in enumerate(fol):
                self.m.memory.put_bytes(buf + 72 * i, addr(k))
                self.wr(buf + 72 * i + 0x18, share)
            self.wr(at + 0x50, cap)
            self.wr(at + 0x58, buf)
            self.wr(at + 0x60, 0)
        self.wr(at + 0x68, len(fol))
        self.m.memory.put_bytes(at + 0x8c, addr(v["addr"]))
        self.m.memory.put_bytes(at + 0xa0, addr(v["leader"]))

    def vault_node(self, shape, vaults):
        """BTreeMap<[u8; 20], Vault> node, offsets as 0x2390bf0 reads them: parent 0x0, vals 0x8 (0xb8 each),
        keys 0x7f0, parent_idx 0x8cc, len 0x8ce, edges 0x8d0."""
        at = self.alloc(0x930)
        self.wr(at, 0)
        count = 0
        for slot, part in enumerate(shape):
            if isinstance(part, tuple):
                child = self.vault_node(part, vaults)
                self.wr(child, at)
                self.wr(child + 0x8cc, slot // 2, 2)
                self.wr(at + 0x8d0 + 8 * (slot // 2), child)
            else:
                v = next(vaults)
                self.m.memory.put_bytes(at + 0x7f0 + 20 * count, addr(v["addr"]))
                self.write_vault(at + 8 + VAL * count, v)
                count += 1
        self.wr(at + 0x8ce, count, 2)
        return at

    def write_collection(self, case):
        vaults, coll = case["vaults"], case["coll"]
        if coll[0] == "btree":
            _k, shape, height = coll
            root = self.vault_node(shape, iter(vaults)) if vaults else 0
            words = [1 << 63, root, height, len(vaults)]
        else:
            _k, cap, head = coll
            buf = self.alloc(ELEM * cap)
            for i, v in enumerate(vaults):
                slot = (head + i) % cap
                self.m.memory.put_bytes(buf + ELEM * slot, addr(v["addr"]))
                self.write_vault(buf + ELEM * slot + 0x18, v)
            words = [cap, buf, head, len(vaults)]
        for k, off in enumerate((0xa18, 0xa20, 0xa28, 0xa30)):
            self.wr(CTX + off, words[k])

    def run(self, case):
        m = self.m
        m.memory.reset(USED)
        self.case, self.events, self.lookups, self.live, self.arena = case, [], [], {}, ARENA
        m.memory.put_bytes(KEY, addr(case["user"]))
        self.wr(CTX + 0x7c8, DEX0)
        self.wr(CTX + 0x7d0, case["n"])
        self.wr(DEX0 + 0x4e0, f2b(case["rate"]))
        self.write_collection(case)
        before = dict(self.live)
        try:
            out = ("ok", m.run(DISPATCH, {RDI: CTX, RSI: 4, RDX: KEY}))
        except Panicked as p:
            out = ("panic", str(p))
        leaked = {p: s for p, s in self.live.items() if p not in before}
        return out, self.events, self.lookups, leaked


def summarize(events):
    return dict(tag4_diags=sum(1 for e in events if e[0] == "diag" and e[2] == LOC_UNSIGNED),
                vault_diags=sum(1 for e in events if e[0] == "diag" and e[2] == LOC_VAULT),
                other_diags=sum(1 for e in events if e[0] == "diag" and e[2] not in (LOC_UNSIGNED, LOC_VAULT)),
                allocs=[e[1] for e in events if e[0] == "alloc"], frees=[e[1] for e in events if e[0] == "free"],
                grows=[e[1:] for e in events if e[0] == "grow"], errdrops=sum(1 for e in events if e[0] == "errdrop"),
                unwrap_locs=[e[1] for e in events if e[0] == "unwrap"])


# ---------------------------------------------------------------------------------------------- vectors

def tree(height, fanout):
    shape = ("k",) * (fanout - 1)
    for _ in range(height):
        shape = (shape,) + ("k", shape) * (fanout - 1)
    return shape


def shape_size(shape):
    return sum(shape_size(p) if isinstance(p, tuple) else 1 for p in shape)


SHARES = [f2b(x) for x in (1.0, 0.5, 0.25, 1 / 3, 1e-6, 0.0, -0.5, 2.0, 1e20, -1e20)] + [
    1 << 63, 0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000000, 0x43DFFFFFFFFFFFFF, 5]
AMOUNTS = [0, 1, -1, 100, 99, 10 ** 6, 10 ** 12, -(10 ** 9), LIMIT, BYPASS, BYPASS + 1, MAX, MIN, 1 << 62]
RATES = [1.0, 0.0, -0.0, 0.5, 1e-6, 2.0, 100.0, -1.0, 1e300, math.inf, -math.inf, math.nan, 1.0000000000000002]


def make_vault(rng, a, user, follow):
    mode = rng.choice([0, 1, 2, 2, 3])
    kids = sorted(rng.sample(range(1000, 1100), rng.randrange(0, 4)))
    others = sorted(rng.sample([k for k in range(1, 60) if k != user], rng.randrange(0, 5)))
    fol = [(k, rng.choice(SHARES + [f2b(rng.uniform(0, 1))] * 4)) for k in others]
    if follow:
        fol.append((user, rng.choice(SHARES + [f2b(rng.uniform(0, 1))] * 6)))
    fol = sorted(fol)[:11]
    if follow and user not in dict(fol):
        fol = sorted(fol[:10] + [(user, f2b(0.5))])
    return dict(addr=a, mode=mode, children=kids, followers=fol, form=rng.choice("db"), leader=a + 7)


def make_case(rng, count, coll_kind, rate=None, n=None, user=None):
    user = user if user is not None else rng.randrange(1, 60)
    addrs = sorted(rng.sample(range(5000, 9000), count))
    vaults = [make_vault(rng, a, user, rng.random() < 0.6) for a in addrs]
    if coll_kind == "btree":
        shapes = [(h, f) for h, f in ((0, count + 1), (1, 2), (1, 3), (1, 4), (1, 6), (2, 2), (2, 3))
                  if shape_size(tree(h, f)) == count and (h > 0 or count <= 11)]
        height, fanout = rng.choice(shapes)
        coll = ("btree", tree(height, fanout), height)
    else:
        cap = count + rng.randrange(0, 4) or 1
        if rng.random() < 0.2:
            cap = max(cap, 4)
        coll = ("deque", cap, rng.randrange(0, cap))
        if coll_kind == "deque_order":     # a ring is iterated in logical, not key, order
            rng.shuffle(vaults)
    amounts = {}
    for v in vaults:
        for a in [v["addr"]] + v["children"]:
            amounts.setdefault(a, rng.choice(AMOUNTS + [rng.randrange(-(10 ** 15), 10 ** 15)] * 6))
    return dict(user=user, vaults=vaults, coll=coll, amounts=amounts,
                rate=rate if rate is not None else rng.choice(RATES + [rng.uniform(0, 3)] * 4),
                n=n if n is not None else rng.randrange(1, 4))


def gen(rng):
    cases = []
    for kind in ("deque", "btree"):
        cases.append(make_case(rng, 0, kind, rate=1.0, n=1))
        cases.append(make_case(rng, 0, kind, rate=1.0, n=0))
        cases.append(make_case(rng, 2, kind, rate=1.0, n=0))
    for count in (1, 2, 3):
        for kind in ("deque", "btree"):
            for _ in range(40):
                cases.append(make_case(rng, count, kind))
    for count in (3, 5, 7, 8, 9, 11, 15, 26):
        for kind in ("deque", "deque_order", "btree"):
            for _ in range(8):
                cases.append(make_case(rng, count, kind))
    # one vault, each share against each amount (follower, mode 0)
    for share in SHARES:
        for amount in AMOUNTS:
            v = dict(addr=5001, mode=0, children=[], followers=[(7, share)], form="d", leader=5008)
            cases.append(dict(user=7, vaults=[v], coll=("deque", 1, 0), amounts={5001: amount},
                              rate=1.0, n=1))
    # large projections: bypass, u64 saturation (diagnostic) and the final sign check
    for k in (1, 2, 3, 4):
        for amount in (BYPASS, BYPASS + 1, MAX, MAX // 2 + 1):
            vs = [dict(addr=6000 + i, mode=0, children=[], followers=[(9, f2b(1.0))], form="b", leader=1)
                  for i in range(k)]
            cases.append(dict(user=9, vaults=vs, coll=("btree", tree(0, k + 1), 0),
                              amounts={6000 + i: amount for i in range(k)}, rate=0.5, n=2))
    # child overflow inside one vault (saturating sum, one diagnostic per overflow)
    for amts in ((MAX, 1, 5), (MIN, -1, -5), (MAX, MAX, MIN), (MAX - 1, 1, 1)):
        v = dict(addr=7000, mode=2, children=[1001, 1002], followers=[(3, f2b(1.0))], form="d", leader=2)
        cases.append(dict(user=3, vaults=[v], coll=("deque", 2, 1), amounts={7000: amts[0], 1001: amts[1],
                                                                              1002: amts[2]}, rate=1e-3, n=1))
    return cases


# ---------------------------------------------------------------------------------------------- comparison

def check(cases, results):
    for c, (got, events, lookups, leaked) in zip(cases, results):
        want, diags, povf, want_lookups, values = model(c)
        s = summarize(events)
        require(got == want, "result: got %r want %r" % (got, want))
        require(lookups == want_lookups, "amount lookup order")
        require(s["vault_diags"] == povf and s["other_diags"] == 0, "projection overflow diagnostics")
        if c["n"] == 0:
            require(s["unwrap_locs"] == [LOC_CH0] and s["allocs"] == [], "empty registry panics before collecting")
            continue
        require(s["errdrops"] == 2, "two error drops")
        n = len(c["vaults"])
        require(s["allocs"] == ([8 * max(4, n)] if n else []) and s["grows"] == [], "one exact allocation")
        if got[0] == "ok":
            require(s["tag4_diags"] == diags, "tag-4 diagnostics")
            require(s["frees"] == s["allocs"] and not leaked, "collected Vec freed")
        else:
            require(s["unwrap_locs"] == [LOC_UNWRAP], "sign check Location")


def tsv(cases, results):
    lines = ["# rate_bits\tclearinghouses\tuser\tvaults (addr|mode|children|followers|form)\tamounts\tresult"
             "\ttag4_diags\tprojection_overflows\n"]
    for c, (got, events, _l, _k) in zip(cases, results):
        s = summarize(events)
        vs = ";".join("%d|%d|%s|%s|%s" % (v["addr"], v["mode"], ",".join(map(str, v["children"])) or "-",
                                          ",".join("%d:%016x" % f for f in v["followers"]) or "-", v["form"])
                      for v in c["vaults"]) or "-"
        am = ",".join("%d:%d" % kv for kv in sorted(c["amounts"].items())) or "-"
        res = "%d" % got[1] if got[0] == "ok" else "panic:" + got[1]
        lines.append("%016x\t%d\t%d\t%s\t%s\t%s\t%s\t%d\n" % (f2b(c["rate"]), c["n"], c["user"], vs, am, res,
                                                           s["tag4_diags"] if got[0] == "ok" else "-",
                                                           s["vault_diags"]))
    return "".join(lines).encode()


MUTANTS = [  # (label, va, original hex, replacement hex)
    ("collector first element +0x18 -> +0x20 at 0x2365a35", 0x2365a38, "18", "20"),
    ("collector next element +0x18 -> +0x20 at 0x2365c32", 0x2365c35, "18", "20"),
    ("collector ring stride 0xd0 -> 0xc8 at 0x2365c26", 0x2365c29, "d0", "c8"),
    ("collector minimum capacity 4 -> 5 at 0x2365aef", 0x2365af1, "04", "05"),
    ("collector size hint shr 4 -> shr 5 at 0x2365ab6", 0x2365ab9, "04", "05"),
    ("btree next value stride 0xb8 -> 0xb0 at 0x2390dbf", 0x2390dc2, "b8", "b0"),
    ("btree next value base +8 -> +0x10 at 0x2390dc9", 0x2390dcc, "08", "10"),
    ("projection mulsd -> addsd at 0x44ab3f5", 0x44ab3f7, "59", "58"),
]


def outcome(h, c):
    try:
        got, events, lookups, leaked = h.run(c)
        s = summarize(events)
        return (got, tuple(lookups), tuple(s["allocs"]), tuple(s["frees"]), tuple(map(tuple, s["grows"])))
    except (Exception, SystemExit) as e:  # a hook refusing the arguments counts as a change
        return ("halt", str(e)[:60])


def main():
    write = "--write" in sys.argv
    image = load_image()
    record, bodies = facts(image)
    cases = gen(random.Random(39144))
    h = Harness(image)
    results = [h.run(c) for c in cases]
    check(cases, results)
    coverage = {}
    for name in EXECUTED_SCOPE + ("projection",):
        insns = bodies[name]
        missed = [hex(i.address) for i in insns if i.address not in h.m.seen]
        coverage[name] = dict(instructions=len(insns), executed=len(insns) - len(missed), not_executed=missed)
    counts = {}
    for c, (got, events, _l, _k) in zip(cases, results):
        form = c["coll"][0] if c["vaults"] else "empty"
        k = "%s %s" % (form, got[0] if got[0] == "ok" else "panic:" + got[1])
        counts[k] = counts.get(k, 0) + 1
    followers = sum(1 for c in cases for v in c["vaults"] if c["user"] in dict(v["followers"]))
    base = [outcome(h, c) for c in cases]
    caught = []
    for label, va, old, new in MUTANTS:
        off = image.offset(va)
        require(bytes(image.blob[off:off + len(old) // 2]).hex() == old, "mutant base bytes: " + label)
        hm = Harness(image, patches={va + k: b for k, b in enumerate(bytes.fromhex(new))})
        changed = sum(outcome(hm, c) != want for c, want in zip(cases, base))
        require(changed > 0, "mutant survived: " + label)
        caught.append(dict(mutant=label, changed_vectors=changed))
    data = tsv(cases, results)
    record.update(vectors=dict(count=len(cases), vault_elements=sum(len(c["vaults"]) for c in cases),
                               follower_elements=followers, outcomes=dict(sorted(counts.items())),
                               file=VECTORS.relative_to(ROOT).as_posix(), file_sha256=digest(data)),
                  coverage=coverage, mutation_controls=caught)
    out = (json.dumps(record, indent=1) + "\n").encode()
    for path, blob in ((HERE / "records.json", out), (VECTORS, data)):
        if write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, "drift in %s" % path.relative_to(ROOT))
    for name, f in record["fdes"].items():
        print("%-13s %s..%s %5d B %s" % (name, f["fde"][0], f["fde"][1], f["size"], f["sha256"][:16]))
    print("closure slot 0x64e5070 -> 0x44ab020 (unique); collector callers",
          " ".join("%s(%s)" % (c["site"], c["fde"]) for c in record["collector_callers"]))
    print("vectors", len(cases), "vault elements", record["vectors"]["vault_elements"], "follower elements",
          followers, "model agreement all")
    for k, v in sorted(counts.items()):
        print("  %-22s %d" % (k, v))
    for name, cv in coverage.items():
        print("executed %-12s %d of %d; missed %s" % (name, cv["executed"], cv["instructions"], cv["not_executed"]))
    print("mutants caught", len(caught), "of", len(MUTANTS))
    for c in caught:
        print("  %-55s %d" % (c["mutant"], c["changed_vectors"]))


if __name__ == "__main__":
    main()
