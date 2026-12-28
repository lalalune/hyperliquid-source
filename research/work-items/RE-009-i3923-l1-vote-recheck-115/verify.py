#!/usr/bin/env python3
"""RE-009 #3923: threshold dispatcher case 1 rechecks the validator L1 vote tracker and applies what it decides.

Static only: tools/x86_115.py interprets the pinned #115 bytes; the binary is never run. Standard library only.

Each scenario builds one exchange image `S` whose validator L1 vote tracker is at `S+0x4058` (layout B) or
`S+0x4bc8` (layout C) and whose staking signer set (staking +0x30) is the BTreeSet at `S+0xdb8` / `S+0x1928`.
Every tracked vote is built by the target vote add 0x3f0e460 (merged RE-010-node115-vote-add-quorum harness,
imported and pinned by SHA-256), one call per voter, from the value 0x3f0e380 builds. Then the threshold setter
runs with selector 1 (`SignatureTrackerName` "v"):

  layout B: 0x54cf1b0 (S, 1, xmm0 = q, xmm1 = i) -> 0x5b97860 -> dispatcher 0x54cae80 case 1 -> 0x5b94490
            (0x4e19e90, closure 0x50ee500 -> 0x3688520, 0x3d9bd70) -> clone -> apply 0x50d3f40 -> drop 0x563cb50
  layout C: 0x54cf3c0 -> 0x5b97860 -> dispatcher 0x54ca6b0 case 1 -> 0x5b8b5a0 -> (same closure) -> apply 0x50d3530

All of that runs from target bytes, including the stake test 0x430a340 (slot 0x64e8ce8). Python serves the
allocator, memcpy/memcmp, the panic slots, the apply (it records the vote it receives and answers 0x1a2 or a
chosen error word) and the error drop 0x5630000 (records the word). The state is read back and compared with a
Python model; the whole heap image of the scenario must be unchanged outside the writes the model predicts.

    python3 -B research/work-items/RE-009-i3923-l1-vote-recheck-115/verify.py [--write]
"""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
from x86_115 import HEAP_BASE, RAX, RDI, RDX, RSI, Halt  # noqa: E402

ADD_PATH = ROOT / "research/work-items/RE-010-node115-vote-add-quorum/verify.py"
ADD_SHA256 = "215adf26c402de2c2726eb4f02cfa224826cbf1a502d341f68168436709cdd3b"


def load_add():
    data = ADD_PATH.read_bytes()
    if hashlib.sha256(data).hexdigest() != ADD_SHA256:
        raise SystemExit("vote-add packet verify.py digest changed: %s" % hashlib.sha256(data).hexdigest())
    spec = importlib.util.spec_from_file_location("vote_add_quorum115", ADD_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ADD = load_add()
REC = ADD.record
WEIGHT = ADD.weight

ORACLE = HERE / "oracle.tsv"
SUMMARY = HERE / "summary.json"
MUTANTS = HERE / "mutants.tsv"

MIN = 0x8000000000000000
D_WORD = 0x800000000000000D
WORDS = {"D": D_WORD, "Q": D_WORD + 1, "C": D_WORD + 2, "P": D_WORD + 3, "G": D_WORD + 4, "E": D_WORD + 6}
ORDER = "DQCPGOE"
ROW, KEY = 0x130, 0xB0
PAIR, SWORD, S = HEAP_BASE + 0x600, HEAP_BASE + 0x700, HEAP_BASE + 0x1000
S_SIZE = 0x4C20
OK_WORD = 0x1A2

LAYOUTS = {
    "B": dict(setter=0x54CF1B0, dispatch=0x54CAE80, collect=0x5B94490, apply=0x50D3F40, tracker=0x4058,
              vset=0xDB8),
    "C": dict(setter=0x54CF3C0, dispatch=0x54CA6B0, collect=0x5B8B5A0, apply=0x50D3530, tracker=0x4BC8,
              vset=0x1928),
    "A": dict(setter=0x2BF2A60, dispatch=0x2BEECD0, collect=0x23489F0, apply=0x2913750, tracker=0x4058,
              vset=0xDB8),
}
ERROR_DROPS = {"B": 0x5630000, "C": 0x5630000, "A": 0x2C94F00}
# Interpreted on top of the vote-add harness (exact FDE starts; main() prints the sizes).
REAL = {
    0x54CF1B0, 0x54CF3C0, 0x54CAE80, 0x54CA6B0, 0x5B97860, 0x5B94490, 0x5B8B5A0, 0x4E19E90, 0x50EE500,
    0x3688520, 0x4506A70, 0x37C7030, 0x39094E0, 0x37C5980, 0x391C6A0, 0x3D9BD70, 0x3D3A500, 0x5963A10,
    0x563CB50, 0x59D4F10, 0x2BF2A60, 0x2BEECD0, 0x23489F0, 0x234D370,
    0x5963650,
    0x262EC80, 0x2337C00, 0x231E050, 0x231DC90, 0x2CA1930, 0x2823850,
}
SIZES = {0x5B94490: 653, 0x5B8B5A0: 653, 0x50EE500: 723, 0x3688520: 2668, 0x3D9BD70: 119, 0x4E19E90: 613}

MEMBERS = ADD.MEMBERS
OUTSIDER = ADD.OUTSIDER


def f2b(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def b2f(v):
    return struct.unpack("<d", struct.pack("<Q", v))[0]


def frac(text):
    return 2.0 / 3.0 if text == "2/3" else float(text)


def member(name):
    return OUTSIDER if name == "x" else MEMBERS[int(name[1:])]


# ---------------------------------------------------------------- keys


def key_sort(key):
    """The l1 vote tracker key order (0x452b0a0, RE-010-node115-vote-key-order): variant, then fields."""
    kind = key[0]
    if kind in "DPG":
        return (ORDER.index(kind), key[1], key[2] if len(key) > 2 else 0)
    if kind == "Q":
        return (ORDER.index(kind), member(key[1]), key[2])
    if kind == "C":
        return (ORDER.index(kind), key[1], member(key[2]))
    if kind == "E":
        return (ORDER.index(kind), key[1], member(key[2]))
    raise ValueError(key)


def key_text(key):
    return ":".join(k.decode() if isinstance(k, bytes) else str(k) for k in key)


def key_bytes(heap, key):
    kind = key[0]
    body = bytearray([0xC3]) * KEY
    struct.pack_into("<Q", body, 0, WORDS[kind])
    if kind in "DCPG":
        text = key[1]
        ptr = heap.take(max(1, len(text)), 0)
        heap.m.memory.put_bytes(ptr, text)
        struct.pack_into("<QQQ", body, 8, len(text), ptr, len(text))
        if kind in "PG":
            body[0x20] = key[2]
        if kind == "C":
            body[0x20:0x34] = member(key[2])
    elif kind == "Q":
        body[8] = key[2]
        body[9:0x1D] = member(key[1])
    elif kind == "E":
        struct.pack_into("<Q", body, 8, key[1])
        for i, off in enumerate((0x10, 0x24, 0x38, 0x4C)):
            body[off:off + 20] = member(key[2]) if i == 0 else MEMBERS[40 + i]
    return bytes(body)


def read_key(m, at):
    """Decode a vote at `at` back into the fixture form (the apply hook's argument)."""
    r = m.memory.read
    word = r(at, 8)
    kind = {v: k for k, v in WORDS.items()}.get(word)
    if kind is None:
        raise Halt("apply got word %#x" % word)
    names = {a: "a%d" % i for i, a in enumerate(MEMBERS)}
    names[OUTSIDER] = "x"
    if kind in "DCPG":
        cap, ptr, length = r(at + 8, 8), r(at + 0x10, 8), r(at + 0x18, 8)
        if cap != length:
            raise Halt("clone capacity %d != length %d" % (cap, length))
        text = m.memory.bytes_at(ptr, length) if length else b""
        if kind in "PG":
            return (kind, text, r(at + 0x20, 1)), [ptr] if length else []
        if kind == "C":
            return (kind, text, names[m.memory.bytes_at(at + 0x20, 20)]), [ptr] if length else []
        return (kind, text), [ptr] if length else []
    if kind == "Q":
        return (kind, names[m.memory.bytes_at(at + 9, 20)], r(at + 8, 1)), []
    return (kind, r(at + 8, 8), names[m.memory.bytes_at(at + 0x10, 20)]), []


# ---------------------------------------------------------------- scenarios

FOUR = {0: 10, 1: 20, 2: 30, 3: 40}
SCENARIOS = []


def entry(key, voters, weights=None, fraction="2/3", s0="1", exp="later", finished=None, wform="rows"):
    """voters: names added one by one through 0x3f0e460 with signer fraction s0 (1 holds every round open);
    exp: expiry relative to the dispatcher time; finished: None (as the tracker sets it) or a forced byte."""
    return dict(key=key, voters=voters, weights=FOUR if weights is None else weights, fraction=fraction, s0=s0,
                exp=exp, finished=finished, wform=wform)


def scenario(name, entries, q, i="1", vset=(0, 1, 2, 3), tform="rows", enabled=1, errors=(), sform="set",
             spare=False):
    entries = sorted(entries, key=lambda e: key_sort(e["key"]))
    keys = [key_sort(e["key"]) for e in entries]
    if len(set(keys)) != len(keys):
        raise SystemExit("duplicate key in %s" % name)
    SCENARIOS.append(dict(name=name, entries=entries, q=q, i=i, vset=list(vset), tform=tform, enabled=enabled,
                          errors=set(errors), sform=sform, spare=spare))


def mixed(tag):
    """One entry of every clonable variant and every closure outcome."""
    return [
        entry(("D", b"ready" + tag), ["a2", "a3", "a1"]),            # stake 90/100, signers 3/4
        entry(("D", b"two" + tag), ["a2", "a3"]),                     # stake 70/100, signers 2/4
        entry(("D", b"short" + tag), ["a0", "a1"]),                   # stake 30/100: never
        entry(("Q", "a5", 1), ["a3", "a2", "a0"]),                   # signers 3/4
        entry(("C", b"TOK" + tag[:1].upper(), "a7"), ["a3", "a1", "a2"]),
        entry(("P", b"perp" + tag, 0), ["a3", "a2"]),
        entry(("G", b"perp" + tag, 1), ["a3", "a2", "a1", "a0"]),     # signers 4/4
        entry(("E", 7, "a9"), ["a2", "a3"]),
        entry(("D", b"open" + tag), []),                              # no round
        entry(("D", b"done" + tag), ["a2", "a3"], s0="0"),            # fired when built: finished
    ]


Q_VALUES = ["0", "-0", "0.25", "0.5", "0.6", "0.75", "1", "nan", "-1", "inf", "5e-324", "0.7"]
for tform in ("rows", "rows_wrapped", "tree", "tree1"):
    for q in Q_VALUES:
        scenario("mixed_%s_q%s" % (tform, q), mixed(b"m"), q, tform=tform)
for q in ("0", "0.5"):
    scenario("disabled_q%s" % q, mixed(b"z"), q, enabled=0)
scenario("empty_tracker", [], "0")
scenario("empty_tracker_tree", [], "0", tform="tree")
# Expiry: the closure skips an entry whose expiry is before the dispatcher time (date, then seconds, then nanos).
EXPIRY = ["earlier_day", "earlier_sec", "earlier_nano", "equal", "later_nano", "later_sec", "later_day"]
scenario("expiry", [entry(("D", b"x%d" % n), ["a3", "a2"], exp=e) for n, e in enumerate(EXPIRY)], "0.25")
# The same after a decided vote: 0x5b94490 and 0x23489f0 test the entries before and after the first decided one
# in two separate loops (in 0x23489f0 each loop has its own inlined copy of the closure).
scenario("expiry_after_first", [entry(("D", b"a0"), ["a3", "a2"])]
         + [entry(("D", b"x%d" % n), ["a3", "a2"], exp=e) for n, e in enumerate(EXPIRY)], "0.25")
# Round map and record deque moved into rings with spare capacity (cap 3, head 1): the vote add leaves them full.
scenario("spare_capacity", mixed(b"s"), "0.5", spare=True)
scenario("spare_capacity_tree", mixed(b"t"), "0", tform="tree", spare=True)
# A forced finished byte skips a round that would pass; a cleared one on a decided round finds nothing.
scenario("forced_finished", [entry(("D", b"f1"), ["a3", "a2", "a1"], finished=1),
                             entry(("D", b"f2"), ["a3", "a2", "a1"], s0="0", finished=0),
                             entry(("D", b"f3"), ["a3", "a2", "a1"])], "0.5")
# Apply errors: the error is dropped and the loop goes on.
scenario("apply_errors", mixed(b"e"), "0", errors={"D:readye", "Q:a5:1", "E:7:a9"})
# Signer set: voters outside it, an empty set, a two-level set.
scenario("signers_outside", [entry(("D", b"o1"), ["a3", "a2", "a4"], weights={0: 10, 1: 20, 2: 30, 3: 40, 4: 0}),
                             entry(("D", b"o2"), ["a3", "a2"])], "0.4", vset=(2, 4, 5, 6, 7))
scenario("signers_empty_q0", [entry(("D", b"e1"), ["a3", "a2"])], "0", vset=())
scenario("signers_empty_q", [entry(("D", b"e1"), ["a3", "a2"])], "0.25", vset=())
scenario("signer_tree", [entry(("D", b"t%d" % n), ["a%d" % v for v in range(n + 2)],
                               weights={v: 1 for v in range(14)}, fraction="0.1") for n in range(10)],
         "0.3", vset=range(14), sform="set1")
# Record sets past the compact-row limit (B-tree sets inside the round record).
FORTY = {v: 1 for v in range(40)}
scenario("forty_voters", [entry(("D", b"v40"), ["a%d" % v for v in range(40)], weights=FORTY, fraction="0.5"),
                          entry(("D", b"v33"), ["a%d" % v for v in range(33)], weights=FORTY, fraction="0.5"),
                          entry(("D", b"v37"), ["a%d" % v for v in range(39, 2, -1)], weights=FORTY, fraction="0.5",
                                wform="tree")],
         "0.9", vset=range(40), sform="set1")
# Stake side: weights forms, a NaN stake fraction, zero weights, a 0.05 O-kind-like fraction.
scenario("weights_forms", [entry(("D", b"w%d" % n), ["a3", "a2", "a1"], wform=f)
                           for n, f in enumerate(("rows", "rows_wrapped", "tree", "tree1"))], "0.5")
scenario("stake_fraction_variants", [entry(("D", b"s0"), ["a3"], fraction="0.05"),
                                     entry(("D", b"s1"), ["a3", "a2", "a1"], fraction="nan"),
                                     entry(("D", b"s2"), ["a0"], weights={0: 0, 1: 0}, fraction="0"),
                                     entry(("D", b"s3"), ["a0"], weights={0: 0, 1: 0}, fraction="-1")], "0")
# Many entries in B-tree form with every second one decided.
scenario("many_tree", [entry(("D", b"n%02d" % n), ["a3", "a2"] + (["a1"] if n % 2 else [])) for n in range(30)],
         "0.6", tform="tree1")


# ---------------------------------------------------------------- harness

def time_words(exp, base):
    (y, o), secs, nanos = base
    days = 0
    if exp == "earlier_day":
        o -= 1
    elif exp == "later_day":
        o += 1
    elif exp == "earlier_sec":
        secs -= 1
    elif exp == "later_sec":
        secs += 1
    elif exp == "earlier_nano":
        nanos -= 1
    elif exp == "later_nano":
        nanos += 1
    elif exp == "later":
        o += 7
    del days
    return REC.ymdf(y, o), secs, nanos


NOW = (REC.date(2026, 12, 19), 45296, 789000000)


class Run(ADD.Run):
    def __init__(self, image, layout, patches=None):
        super().__init__(image, patches)
        self.lay = LAYOUTS[layout]
        m = self.m
        m.real = frozenset(set(ADD.REAL) | REAL)
        m.step_limit = 50000000
        self.live = {}

        def alloc(mm):
            size = mm.regs[RDI]
            ptr = self.heap.take(size, 0x4D)
            self.live[ptr] = size
            mm.regs[RAX] = ptr

        def realloc(mm):
            old, size = mm.regs[RDI], mm.regs[RSI]
            new = self.heap.take(size, 0x4D)
            m.memory.copy(new, old, min(size, self.live.pop(old, size)))
            self.live[new] = size
            mm.regs[RAX] = new

        def free(mm):
            ptr = mm.regs[RDI]
            if ptr in self.live:
                if self.live[ptr] != mm.regs[RSI]:
                    self.bad_free.append((ptr, mm.regs[RSI]))
                del self.live[ptr]
            elif ptr >= self.mark:
                self.bad_free.append((ptr, mm.regs[RSI]))
            else:
                self.old_free.append(ptr)

        m.slots[self.rel[ADD.ALLOC]] = alloc
        m.slots[self.rel[ADD.ALLOC_ALIGNED]] = alloc
        m.slots[self.rel[ADD.REALLOC]] = realloc
        m.slots[self.rel[ADD.REALLOC_ALIGNED]] = realloc
        m.slots[self.rel[ADD.FREE]] = free

        def apply(mm):
            key, strings = read_key(m, mm.regs[RSI])
            if mm.regs[RDX] != S:
                raise Halt("apply state %#x" % mm.regs[RDX])
            self.applied.append(key)
            for p in strings:          # the apply owns its clone
                self.live.pop(p, None)
            word = 0x98 if key_text(key) in self.sc["errors"] else OK_WORD
            m.memory.put_bytes(mm.regs[RDI], bytes([0xE7]) * 0x70)
            m.memory.write(mm.regs[RDI], 2, word)

        def error_drop(mm):
            self.dropped.append(m.memory.read(mm.regs[RDI], 2))

        m.calls[self.lay["apply"]] = apply
        m.calls[ERROR_DROPS[layout]] = error_drop

    # -- building

    def build(self, sc):
        m = self.m
        m.memory.reset()
        self.heap = REC.Heap(m)
        self.sc = sc
        self.frees = self.reallocs = 0
        lay = self.lay
        w = m.memory.write
        m.memory.put_bytes(S, bytes([0x2C]) * S_SIZE)
        tracker = S + lay["tracker"]
        vset = S + lay["vset"]
        keys = sorted(MEMBERS[i] for i in sc["vset"])
        root, height = REC.build_tree(self.heap, [(k, b"") for k in keys], WEIGHT.SET,
                                      max_leaf=11 if sc["sform"] == "set" else 2) if keys else (0, 0)
        w(vset, 8, root)
        w(vset + 8, 8, height)
        w(vset + 0x10, 8, len(keys))
        w(SWORD, 8, vset)
        (y, o), secs, nanos = NOW
        w(S + 0x60, 8, REC.ymdf(y, o) | secs << 32)
        w(S + 0x68, 4, nanos)
        # Tracker header fields the setter writes (+0x30 / +0x38) and the enable byte (+0x40).
        m.memory.put_bytes(tracker + 0x30, struct.pack("<dd", 0.125, 3.5))
        w(tracker + 0x40, 1, sc["enabled"])
        # Values are built in place: first the rows (keys and value headers), then the votes.
        items = []
        for e in sc["entries"]:
            items.append((key_bytes(self.heap, e["key"]), bytes([0x3E]) * 0x80))
        REC.put_map(self.heap, tracker, sc["tform"], items, REC.MAP, ROW)
        rows = REC.read_map(m, tracker, REC.MAP, ROW, KEY)
        self.rows = rows
        for e, (_k, val) in zip(sc["entries"], rows):
            v = bytearray([0x3E]) * 0x80
            struct.pack_into("<QQQ", v, 0, 15, 0x79D37C, 15)
            struct.pack_into("<QQQQ", v, 0x18, 0, 8, 0, 0)
            struct.pack_into("<dd", v, 0x38, frac(e["s0"]), 1.75)
            d, s, n = time_words(e["exp"], NOW)
            struct.pack_into("<IIIB", v, 0x70, d, s, n, 0)
            m.memory.put_bytes(val, bytes(v))
            pad = b"" if e["wform"].startswith("tree") else bytes(4)
            witems = [(MEMBERS[i], pad + s_.to_bytes(8, "little")) for i, s_ in sorted(e["weights"].items())]
            REC.put_map(self.heap, val + 0x48, e["wform"], witems, REC.AMAP, 0x20)
            m.memory.put_bytes(val + 0x68, struct.pack("<d", frac(e["fraction"])))
            fired = False
            for voter in e["voters"]:
                a = member(voter)
                m.memory.put_bytes(PAIR, b"\x01" + a + b"\x01" + a)
                ret = m.run(ADD.START, {x.RDI: val, RSI: PAIR, RDX: val + 0x48, x.RCX: SWORD})
                fired |= ret & 0xFF == 1
            w(val + 0x7C, 1, int(fired) if e["finished"] is None else e["finished"])
            if sc["spare"]:
                self.spread(val + 0x18, ADD.ROUND, lambda row: self.spread(row, ADD.RECORD, None))

    def spread(self, at, size, inner):
        """Move the one row of the flat L1Map at `at` into a new ring {cap 3, head 1}."""
        r = self.m.memory.read
        cap, ptr, head, length = (r(at + o, 8) for o in (0, 8, 0x10, 0x18))
        if cap == MIN or length != 1:
            return
        new = self.heap.take(3 * size, 0x6B)
        self.m.memory.copy(new + size, ptr + (head % cap) * size, size)
        self.m.memory.write(at, 8, 3)
        self.m.memory.write(at + 8, 8, new)
        self.m.memory.write(at + 0x10, 8, 1)
        if inner:
            inner(new + size)

    # -- reading

    def read_set(self, at):
        rows = REC.read_map(self.m, at, WEIGHT.SET, 0x14, 0x14)
        return sorted(self.m.memory.bytes_at(k, 20) for k, _ in rows)

    def read_weights(self, at):
        r = self.m.memory.read
        tree = r(at, 8) == MIN
        rows = REC.read_map(self.m, at, REC.AMAP, 0x20, 0x14)
        return {self.m.memory.bytes_at(k, 20): r(v if tree else v + 4, 8) for k, v in rows}

    def entry_state(self, val):
        m = self.m
        r = m.memory.read
        rounds = REC.read_map(m, val + 0x18, None, ADD.ROUND, 0)
        if len(rounds) > 1:
            raise Halt("more than one round")
        rnd = None
        if rounds:
            at = rounds[0][0]
            recs = REC.read_map(m, at, None, ADD.RECORD, 0)
            if len(recs) != 1:
                raise Halt("round holds %d records" % len(recs))
            rnd = dict(at=at, pending=r(at + 0x20, 1), validators=self.read_set(recs[0][0]),
                       signers=self.read_set(recs[0][0] + 0x20))
        d, s, n = r(val + 0x70, 4), r(val + 0x74, 4), r(val + 0x78, 4)
        return dict(round=rnd, finished=r(val + 0x7C, 1), weights=self.read_weights(val + 0x48),
                    fraction=b2f(r(val + 0x68, 8)), sfrac=r(val + 0x38, 8), second=r(val + 0x40, 8),
                    expires=(REC.decode_date(d), s, n))

    # -- the set step

    def set_step(self, sc):
        m = self.m
        lay = self.lay
        before = [self.entry_state(val) for _k, val in self.rows]
        self.mark = self.heap.at
        image = bytes(m.memory.heap[:self.mark - HEAP_BASE])
        self.live = {}
        self.applied, self.dropped, self.bad_free, self.old_free = [], [], [], []
        q, i = frac(sc["q"]), frac(sc["i"])
        if sc["q"] == "-0":
            q = -0.0
        m.xmm[0], m.xmm[1] = f2b(q), f2b(i)
        m.run(lay["setter"], {RDI: S, RSI: 1})
        after = [self.entry_state(val) for _k, val in self.rows]
        changed = [j for j, (a, b) in enumerate(zip(image, m.memory.heap[:self.mark - HEAP_BASE])) if a != b]
        return before, after, changed, f2b(q), f2b(i)


# ---------------------------------------------------------------- model


def quorum_reached(weights, fraction, voters):
    voted = 0
    for v in voters:
        if v in weights:
            voted += weights[v]
            if voted >> 64:
                return False
    total = sum(weights.values())
    if total >> 64:
        return False
    return float(voted) > float(total) * fraction


def signer_share(fraction, vset, signers):
    if fraction == 0.0:
        return True
    count = sum(1 for s in signers if s in vset)
    return float(count) > float(len(vset)) * fraction


NEGATIVES = ("finished_not_skipped", "expiry_ignored", "expiry_inclusive", "stale_signer_fraction",
             "enabled_ignored", "signer_share_ge", "zero_not_bypassed", "closed_rounds_rescanned", "stake_skipped")


def model(sc, before, q_bits, wrong=None):
    """Indices of the entries decided, in key order: the setter stores q in every entry, then, when the tracker is
    enabled, every entry that is not finished, not expired and has a pending round that now passes both tests is
    decided (round closed, finished set) and applied. `wrong` names one negative-control variant."""
    q = b2f(q_bits)
    vset = set(MEMBERS[i] for i in sc["vset"])
    (y, o), secs, nanos = NOW
    now = (REC.days_from_ce(y, o), secs, nanos)
    decided = []
    if not sc["enabled"] and wrong != "enabled_ignored":
        return decided
    for j, st in enumerate(before):
        if st["finished"] and wrong != "finished_not_skipped":
            continue
        if wrong == "expiry_inclusive":
            if now >= st["expires"]:
                continue
        elif wrong != "expiry_ignored" and now > st["expires"]:
            continue
        rnd = st["round"]
        if rnd is None or not rnd["pending"] and wrong != "closed_rounds_rescanned":
            continue
        frac_q = b2f(st["sfrac"]) if wrong == "stale_signer_fraction" else q
        stake = wrong == "stake_skipped" or quorum_reached(st["weights"], st["fraction"], rnd["validators"])
        if wrong == "signer_share_ge":
            share = frac_q == 0.0 or float(sum(1 for v in rnd["signers"] if v in vset)) >= float(len(vset)) * frac_q
        elif wrong == "zero_not_bypassed":
            share = float(sum(1 for v in rnd["signers"] if v in vset)) > float(len(vset)) * frac_q
        else:
            share = signer_share(frac_q, vset, rnd["signers"])
        if stake and share:
            decided.append(j)
    return decided


def names(addrs):
    out = []
    for a in addrs:
        out.append("x" if a == OUTSIDER else "a%d" % MEMBERS.index(a))
    return ",".join(out) or "-"


def run_scenario(run, sc):
    """One oracle row per entry plus the scenario's own row; raises Halt on any divergence from the model."""
    run.build(sc)
    before, after, changed, q_bits, i_bits = run.set_step(sc)
    decided = model(sc, before, q_bits)
    keys = [e["key"] for e in sc["entries"]]
    want_applied = [keys[j] for j in decided]
    problems = []
    if run.applied != want_applied:
        problems.append("applied %s want %s" % ([key_text(k) for k in run.applied],
                                                [key_text(k) for k in want_applied]))
    want_errors = [0x98 for k in want_applied if key_text(k) in sc["errors"]]
    if run.dropped != want_errors:
        problems.append("error drops %s" % run.dropped)
    m = run.m
    tracker = S + run.lay["tracker"]
    if (m.memory.read(tracker + 0x30, 8), m.memory.read(tracker + 0x38, 8)) != (q_bits, i_bits):
        problems.append("tracker pair")
    allowed = set(range(tracker + 0x30 - HEAP_BASE, tracker + 0x40 - HEAP_BASE))
    for j, ((_k, val), b, a) in enumerate(zip(run.rows, before, after)):
        if (a["sfrac"], a["second"]) != (q_bits, i_bits):
            problems.append("entry %d pair" % j)
        allowed.update(range(val + 0x38 - HEAP_BASE, val + 0x48 - HEAP_BASE))
        if j in decided:
            if a["finished"] != 1 or a["round"]["pending"] != 0:
                problems.append("entry %d not closed" % j)
            allowed.add(val + 0x7C - HEAP_BASE)
            allowed.add(a["round"]["at"] + 0x20 - HEAP_BASE)
        elif (a["finished"], a["round"] and a["round"]["pending"]) != (b["finished"], b["round"] and
                                                                         b["round"]["pending"]):
            problems.append("entry %d changed" % j)
    stray = [c for c in changed if c not in allowed]
    if stray:
        problems.append("stray writes at %s" % ",".join("%#x" % (HEAP_BASE + c) for c in stray[:6]))
    if run.bad_free:
        problems.append("bad free %s" % run.bad_free[:3])
    if run.old_free:
        problems.append("freed a pre-existing block")
    if run.live:
        problems.append("leaked %d blocks (%s bytes)" % (len(run.live), sorted(run.live.values())))
    if problems:
        raise Halt("; ".join(problems))
    rows = []
    (y, o), secs, nanos = NOW
    now = "%d,%d,%d" % (REC.days_from_ce(y, o), secs, nanos)
    for j, (e, b, a) in enumerate(zip(sc["entries"], before, after)):
        rnd = b["round"]
        rows.append("\t".join([
            sc["name"], key_text(e["key"]), ",".join("%s=%d" % (names([k]), b["weights"][k]) for k in sorted(
                b["weights"])) or "-",
            "%016x" % f2b(b["fraction"]), "%d,%d,%d" % b["expires"], now, str(b["finished"]),
            "none" if rnd is None else "%d;%s;%s" % (rnd["pending"], names(rnd["validators"]), names(rnd["signers"])),
            "%016x" % b["sfrac"], "%016x" % q_bits, names(sorted(MEMBERS[i] for i in sc["vset"])),
            str(sc["enabled"]), "1" if key_text(e["key"]) in sc["errors"] else "0",
            str(decided.index(j)) if j in decided else "-", str(a["finished"]),
            "none" if a["round"] is None else str(a["round"]["pending"])]))
    return rows, dict(entries=len(sc["entries"]), applied=len(run.applied), errors=len(run.dropped),
                      before=before, q_bits=q_bits, decided=decided, sc=sc,
                      btree=int(sc["tform"].startswith("tree")))


HEADER = ("scenario\tkey\tweights\tfraction_bits\texpires\tnow\tfinished\tround(pending;validators;signers)\t"
          "signer_fraction_bits\tq_bits\tsigner_set\tenabled\tapply_error\tapplied_at\tfinished_after\tpending_after")


def table(image, layout, patches=None, only=None):
    run = Run(image, layout, patches)
    lines, stats, halts = [], [], 0
    table.run = run
    for sc in SCENARIOS:
        if only is not None and sc["name"] not in only:
            continue
        try:
            rows, st = run_scenario(run, sc)
            lines += rows
            stats.append(st)
        except Halt as exc:
            halts += 1
            lines.append("%s\thalt:%s" % (sc["name"], exc))
    return lines, stats, halts


WITNESS = {
    0x54CB082: "80bd9840000000",          # cmpb $0x0,0x4098(%rbp)   tracker +0x40 (enable byte), layout B
    0x54CB089: "0f8429050000",            # je  return               disabled: nothing is rechecked
    0x54CB1B4: "e8d7926c00",              # call 0x5b94490           collect the decided votes
    0x54CB26C: "483b5c2468",              # cmp 0x68(%rsp),%rbx      None word 0x8000000000000014 ends the loop
    0x54CB4EA: "e8518ac0ff",              # call 0x50d3f40           apply(out, clone, S)
    0x54CB4EF: "6681bc24a0020000a201",    # cmpw $0x1a2,0x2a0(%rsp)  success word
    0x54CB56D: "e88e4a1600",              # call 0x5630000           drop the error and go on
    0x50EE51E: "80797c00",                # cmpb $0x0,0x7c(%rcx)     finished entries are skipped
    0x50EE534: "3b7970",                  # cmp 0x70(%rcx),%edi      expiry date word (then +0x74, +0x78)
    0x50EE574: "e8a79f59fe",              # call 0x3688520           round scan (value, value+0x48, signer set)
    0x50EE5B5: "4883bc24e000000000",      # cmpq $0x0,0xe0(%rsp)     any round closed?
    0x50EE5DB: "41c6467c01",              # movb $0x1,0x7c(%r14)     mark finished
    0x36886D9: "807a2000",                # cmpb $0x0,0x20(%rdx)     only pending rounds
    0x3688645: "f20f104638",              # movsd 0x38(%rsi),%xmm0   signer fraction of the entry
    0x3688926: "ff15bc03e602",            # call *0x64e8ce8          stake test 0x430a340
    0x3688AA8: "660f2ec1",                # ucomisd %xmm1,%xmm0      fraction 0.0 bypass
    0x3688CCF: "0f97c3",                  # seta %bl                 count > len * fraction
    0x3688D26: "41c6452000",              # movb $0x0,0x20(%r13)     close the round
    0x54CF28F: "488d8388400000",          # lea 0x4088(%rbx),%rax    selector 1: tracker +0x30 first
    0x54CF257: "f20f110f",                # movsd %xmm1,(%rdi)       q (the caller's xmm0)
    0x54CF25B: "f20f114708",              # movsd %xmm0,0x8(%rdi)    i (the caller's xmm1)
    0x54CA8B2: "80bd084c000000",          # cmpb $0x0,0x4c08(%rbp)   layout C enable byte
    0x2BEEED2: "80bd9840000000",          # cmpb $0x0,0x4098(%rbp)   layout A enable byte
}


# Mutation: every conditional jump of the case-1 path, flipped one at a time and run on SAMPLE in its layout.
MUTATE = (("B", 0x5B94490, None), ("B", 0x50EE500, None), ("B", 0x3688520, None),
          ("B", 0x54CAE80, (0x54CB082, 0x54CB5B8)), ("C", 0x5B8B5A0, None), ("C", 0x54CA6B0, (0x54CA8B2, 0x54CADEA)),
          ("A", 0x23489F0, None), ("A", 0x2BEECD0, (0x2BEEED2, 0x2BEF40A)))
SAMPLE = ("mixed_rows_q0.5", "mixed_tree1_q0.75", "mixed_rows_qnan", "disabled_q0", "empty_tracker", "expiry",
          "expiry_after_first", "forced_finished", "apply_errors", "signers_empty_q0", "signers_empty_q",
          "forty_voters", "many_tree", "spare_capacity")
COVER = (0x5B94490, 0x5B8B5A0, 0x23489F0, 0x50EE500, 0x3688520, 0x3D9BD70, 0x4E19E90, 0x262EC80)


def jcc_sites(image, start, window=None):
    s, e = image.exact_fde(start)
    lo, hi = window or (s, e)
    out = []
    for r in x.decode_range(image, s, e):
        if r.op == "jcc" and lo <= r.va < hi:
            at = r.va if r.data[0] != 0x0F else r.va + 1
            out.append((r.va, at, r.data[at - r.va]))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--layouts", default="")
    ap.add_argument("--no-mutants", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    print("target", x.SHA256)
    print("vote-add harness", ADD_PATH.relative_to(ROOT), ADD_SHA256)
    sizes = []
    for va in sorted(REAL):
        s, e = image.exact_fde(va)
        if va in SIZES and e - s != SIZES[va]:
            raise SystemExit("FDE size of %#x" % va)
        sizes.append("%#x:%d" % (va, e - s))
    print("interpreted on top of the vote-add harness (%d):" % len(sizes), " ".join(sizes))
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        if image.blob[image.offset(va):image.offset(va) + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    if image.relative().get(0x64E8CE8) != 0x430A340:
        raise SystemExit("slot 0x64e8ce8")
    print("witness instructions: %d; RELATIVE slot 0x64e8ce8 -> 0x430a340" % len(WITNESS))
    only = set(args.only.split(",")) if args.only else None
    tables, results, seen = {}, {}, {}
    status = 0
    for layout in (args.layouts or "".join(LAYOUTS)):
        lines, stats, halts = table(image, layout, only=only)
        seen[layout] = set(table.run.m.seen)
        tables[layout], results[layout] = lines, stats
        print("layout %s: scenarios %d, halts %d, entries %d, applied %d, apply errors %d" % (
            layout, len(stats), halts, sum(s["entries"] for s in stats), sum(s["applied"] for s in stats),
            sum(s["errors"] for s in stats)))
        for ln in lines:
            if "halt:" in ln:
                print("  ", ln)
                status = 1
    first = next(iter(tables))
    for layout, lines in tables.items():
        if lines != tables[first]:
            print("layout %s rows differ from layout %s" % (layout, first))
            status = 1
    stats = results[first]
    negatives = {}
    for wrong in NEGATIVES:
        negatives[wrong] = sum(1 for st in stats if model(st["sc"], st["before"], st["q_bits"], wrong) != st["decided"])
    print("negative controls (scenarios that reject each wrong model):", negatives)
    if not all(negatives.values()):
        status = 1
    cover = {}
    for va in COVER:
        s, e = image.exact_fde(va)
        rows = x.decode_range(image, s, e)
        hit = set().union(*seen.values())
        cover["%#x" % va] = "%d/%d" % (sum(1 for r in rows if r.va in hit), len(rows))
    print("instructions reached:", cover)
    mutants = []
    if not args.no_mutants and only is None:
        base = {}
        for layout, start, window in MUTATE:
            if layout not in base:
                base[layout] = table(image, layout, only=set(SAMPLE))[0]
                base[layout + "seen"] = set(table.run.m.seen)
            for va, at, opcode in jcc_sites(image, start, window):
                got = table(image, layout, {at: opcode ^ 1}, only=set(SAMPLE))[0]
                killed = len({a.split("\t")[0] for a, b in zip(got, base[layout]) if a != b}
                             | ({"<length>"} if len(got) != len(base[layout]) else set()))
                mutants.append(dict(layout=layout, function="%#x" % start, va="%#x" % va,
                                    reached=va in base[layout + "seen"], killed=killed))
        survived = [r["va"] for r in mutants if r["reached"] and not r["killed"]]
        print("mutants: %d sites, %d killed, reached survivors %s, unreached %s" % (
            len(mutants), sum(1 for r in mutants if r["killed"]), survived,
            [r["va"] for r in mutants if not r["reached"]]))
        if survived:
            status = 1
    if only is not None:
        return status
    body = [ln.split("\t") for ln in tables[first]]
    summary = {
        "target_sha256": x.SHA256,
        "vote_add_packet_verify_sha256": ADD_SHA256,
        "layouts": {k: dict(setter="%#x" % v["setter"], dispatcher="%#x" % v["dispatch"],
                            collect="%#x" % v["collect"], apply="%#x" % v["apply"],
                            error_drop="%#x" % ERROR_DROPS[k], tracker="S+%#x" % v["tracker"],
                            signer_set="S+%#x" % v["vset"]) for k, v in LAYOUTS.items()},
        "interpreted": sizes,
        "scenarios": len(stats),
        "entries": len(body),
        "runs": len(stats) * len(tables),
        "applied": sum(s["applied"] for s in stats),
        "apply_errors": sum(s["errors"] for s in stats),
        "btree_tracker_scenarios": sum(s["btree"] for s in stats),
        "entries_by_outcome": {
            "decided": sum(1 for r in body if r[13] != "-"),
            "finished_before": sum(1 for r in body if r[6] == "1"),
            "no_round": sum(1 for r in body if r[7] == "none"),
            "expired": sum(1 for r in body if tuple(map(int, r[4].split(","))) < tuple(map(int, r[5].split(",")))),
        },
        "layouts_identical": all(lines == tables[first] for lines in tables.values()),
        "negative_controls_scenarios": negatives,
        "instructions_reached": cover,
        "mutation_sample": list(SAMPLE),
        "mutants": {"sites": len(mutants), "killed": sum(1 for r in mutants if r["killed"]),
                    "survived_reached": [r["va"] for r in mutants if r["reached"] and not r["killed"]],
                    "unreached": [r["va"] for r in mutants if not r["reached"]]},
    }
    files = {
        ORACLE: HEADER + "\n" + "\n".join(tables[first]) + "\n",
        SUMMARY: json.dumps(summary, indent=1, sort_keys=True) + "\n",
    }
    if mutants:
        files[MUTANTS] = "layout\tfunction\tva\treached\tkilled_scenarios_of_%d\n" % len(SAMPLE) + "\n".join(
            "%s\t%s\t%s\t%d\t%d" % (r["layout"], r["function"], r["va"], r["reached"], r["killed"])
            for r in mutants) + "\n"
    for path, text in files.items():
        if args.write:
            path.write_text(text, encoding="utf-8")
            print("wrote", path.relative_to(ROOT))
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print("differs:", path.relative_to(ROOT))
            status = 1
    print("ok" if status == 0 else "FAILED")
    return status


if __name__ == "__main__":
    sys.exit(main())
