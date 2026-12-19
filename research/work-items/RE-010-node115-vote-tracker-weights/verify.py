#!/usr/bin/env python3
"""RE-010 #3924: node #115 weights of a new l1 vote (0x4224130) and the whole tracker chain on vote sequences.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of 0x4224130 and of every interpreted callee, the GOT bindings 0x64e8d10 -> 0x4224130 and
  0x64e8d08 -> 0x4224b30, and the witness instructions;
* weights.tsv: 0x4224130 run from entry to return on a staking state (current-stake map at +0x10, profiles at
  +0xd0) in ring and B-tree forms. Interpreted: 0x4224130, the collector 0x3daca10, the active-signer predicate
  0x42302d0, the profile lookup 0x3c3f5a0 and the sorted-map constructor 0x3cc5980 with everything they reach.
  Stubbed by contract (arguments checked): the active-signer map builder 0x4224b30 (slot 0x64e8d08), which answers
  the scenario's signer -> weight map;
* chain.tsv: the tracker 0x3691520 run from entry to return once per vote on one tracker that starts empty, with
  0x4224130 and the vote add 0x3f0e460 interpreted (only 0x4224b30 stubbed as above, the prefix query 0x3f0ed80
  answering false and the vote drop 0x36dfda0 recorded). Steps may edit the staking state between votes;
* corruption controls: each patched byte must change its table.

Without --write the derived tables must equal weights.tsv and chain.tsv byte for byte; --write regenerates them.
Standard library only.

    python3 research/work-items/RE-010-node115-vote-tracker-weights/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, load_image  # noqa: E402


def _load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


record = _load("vote_tracker_record", "RE-010-node115-vote-tracker-record")   # map/tree builders, dates, keys
quorum = _load("vote_add_quorum", "RE-010-node115-vote-add-quorum")           # 0x3f0e460 callee list, round reader
weight = _load("vote_quorum_weight", "RE-010-node115-vote-quorum-weight")      # voter-set node layout

WEIGHTS_TABLE, CHAIN_TABLE = HERE / "weights.tsv", HERE / "chain.tsv"
WEIGHTS, WEIGHTS_SIZE, WEIGHTS_SLOT = 0x4224130, 384, 0x64E8D10
ACTIVE, ACTIVE_SLOT = 0x4224B30, 0x64E8D08
TRACKER, TRACKER_SIZE = 0x3691520, 2964
ADD, QUERY, DROP = 0x3F0E460, 0x3F0ED80, 0x36DFDA0
# Interpreted for 0x4224130 (exact FDE starts; main() prints the sizes). Found with --discover from 0x4224130, the
# profile lookup 0x3c3f5a0 (slot 0x64e4f48) and the sort 0x36f7770 (slot 0x64e9330).
WEIGHTS_REAL = (WEIGHTS, 0x3C3F5A0, 0x36F7770, 0x3550DA0, 0x3701B50, 0x37C2EF0, 0x3880DB0, 0x392CC20, 0x3CC5980,
                0x3D08DF0, 0x3D78220, 0x3D99000, 0x3DACA10, 0x3DEF120, 0x3E9DC70, 0x42302D0, 0x42320D0, 0x436CA80,
                0x43BD550, 0x43BD910, 0x4553FD0, 0x4554CB0, 0x4563680)
IMPORTS = {"memcmp": 0x64DFB50, "memcpy": 0x64DF508, "memmove": 0x64DF568, "bcmp": 0x64DF9F8}
ALLOC, REALLOC, REALLOC_ALIGNED, ALLOC_ALIGNED, FREE = 0x64DF480, 0x64DF588, 0x64DF580, 0x64DF590, 0x64DF4A0
PANICS = (0x64DF490, 0x64DF498, 0x64DF4C0, 0x64DF520, 0x64DF848, 0x64DF770, 0x64DF830)
MIN = 0x8000000000000000

OUT, VOTER_AT, STAKING, TRACKER_AT = HEAP_BASE + 0x100, HEAP_BASE + 0x200, HEAP_BASE + 0x1000, HEAP_BASE + 0x2000
CLONE, TIME = HEAP_BASE + 0x3000, HEAP_BASE + 0x3100
MODE = 0x03
# Current-stake map at staking +0x10: Address -> (minimum, current); ring rows 0x28 (key, 4 pad, value at +0x18),
# B-tree nodes with the values first (parent +0xb0, keys +0xb8), as pinned by RE-008-i3928-reward-delegation-
# btree-emulation for this map.
STAKES = dict(keys=0xB8, kstride=0x14, vals=0x0, vstride=0x10, len=0x196, edges=0x198, parent=0xB0, pidx=0x194,
              leaf=0x198, internal=0x1F8)
# Profiles at staking +0xd0: Address -> 0x58-byte profile (signer at +0x3c); ring rows 0x70, B-tree parent first.
PROFILES = dict(keys=0x3D0, kstride=0x14, vals=0x8, vstride=0x58, len=0x4AE, edges=0x4B0, parent=0x0, pidx=0x4AC,
                leaf=0x4B0, internal=0x510)
AMAP = record.AMAP


def addr(i):
    return bytes([i]) + bytes(range(0x51, 0x64))


def signer_of(i):
    return bytes([i]) + bytes(range(0x91, 0xA4))


def name(a):
    if a[1:] == bytes(range(0x51, 0x64)):
        return "o%02x" % a[0]
    if a[1:] == bytes(range(0x91, 0xA4)):
        return "s%02x" % a[0]
    return "?" + a.hex()


class Run:
    """One machine with the import, allocator and panic hooks; scenario state is rebuilt per run."""

    def __init__(self, image, real, patches=None):
        self.m = m = Machine(image, patches)
        self.rel = rel = image.relative()
        self.stubs = {}
        for nm, slot in IMPORTS.items():
            self.stubs[nm] = 0x7700000000 + slot
            m.memory.statics[slot] = self.stubs[nm]
        for slot, target in rel.items():
            if 0x64DF000 <= slot < 0x6500000 and slot not in m.memory.statics:
                m.memory.statics[slot] = target

        def memcmp(mm):
            n = mm.regs[RDX]
            a, b = m.memory.bytes_at(mm.regs[RDI], n), m.memory.bytes_at(mm.regs[RSI], n)
            mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

        def memcpy(mm):
            m.memory.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
            mm.regs[RAX] = mm.regs[RDI]

        def alloc(mm):
            mm.regs[RAX] = self.heap.take(mm.regs[RDI], 0x4D)

        def realloc(mm):
            new = self.heap.take(mm.regs[RSI], 0x4D)
            m.memory.copy(new, mm.regs[RDI], mm.regs[RSI])
            mm.regs[RAX] = new

        def free(mm):
            self.frees += 1

        def halt(why):
            def hook(mm):
                raise Halt(why)
            return hook

        m.slots = {self.stubs["memcmp"]: memcmp, self.stubs["bcmp"]: memcmp, self.stubs["memcpy"]: memcpy,
                   self.stubs["memmove"]: memcpy, rel[ALLOC]: alloc, rel[FREE]: free, rel[REALLOC]: realloc,
                   rel[REALLOC_ALIGNED]: realloc, rel[ALLOC_ALIGNED]: alloc, ACTIVE: self.active}
        for slot in PANICS:
            m.slots[rel[slot]] = halt("panic")
        m.calls = {QUERY: self.query, DROP: self.drop}
        m.real = frozenset(real)
        m.step_limit = 30000000

    def active(self, mm):
        if (mm.regs[RSI], mm.regs[RDX] & 0xFF, mm.regs[RCX]) != (STAKING, MODE, STAKING):
            raise Halt("0x4224b30 arguments")
        self.active_calls += 1
        scratch = self.heap.take(0x20)
        form, members = self.sc["aform"], self.sc["active"]
        pad = b"" if form.startswith("tree") else bytes(4)
        items = [(signer_of(i), pad + (0x100 + i).to_bytes(8, "little")) for i in sorted(members)]
        record.put_map(self.heap, scratch, form, items, AMAP, 0x20)
        self.m.memory.copy(mm.regs[RDI], scratch, 0x20)

    def query(self, mm):
        mm.regs[RAX] = 0

    def drop(self, mm):
        self.drops += 1

    def reset(self, sc):
        m = self.m
        m.memory.reset()
        self.sc = sc
        self.heap = record.Heap(m)
        self.frees = self.active_calls = self.drops = 0
        m.memory.put_bytes(STAKING, bytes([0x77]) * 0x400)
        self.put_staking(sc)

    def put_staking(self, sc):
        """Stakes at +0x10, the staking set at +0x30 and profiles at +0xd0."""
        m = self.m
        w = m.memory.write
        pad = b"" if sc["sform"].startswith("tree") else bytes(4)
        items = [(addr(i), pad + struct.pack("<QQ", 0xA000 + i, sc["stakes"][i])) for i in sorted(sc["stakes"])]
        record.put_map(self.heap, STAKING + 0x10, sc["sform"], items, STAKES, 0x28)
        keys = sorted(addr(i) for i in sc.get("set", ()))
        root, height = record.build_tree(self.heap, [(k, b"") for k in keys], weight.SET) if keys else (0, 0)
        w(STAKING + 0x30, 8, root)
        w(STAKING + 0x38, 8, height)
        w(STAKING + 0x40, 8, len(keys))
        prof = []
        for i in sorted(sc["profiles"]):
            v = bytearray([0x2C]) * 0x58
            v[0x3C:0x50] = signer_of(sc["profiles"][i])
            prof.append((addr(i), (b"" if sc["pform"] == "tree" else bytes(4)) + bytes(v)))
        record.put_map(self.heap, STAKING + 0xD0, sc["pform"], prof, PROFILES, 0x70)


def read_weights(m, at):
    """(form, [(name, current)]) of the Address -> u64 map at `at`."""
    tree = m.memory.read(at, 8) == MIN
    rows = record.read_map(m, at, AMAP, 0x20, 20)
    out = []
    for k, v in rows:
        out.append((name(m.memory.bytes_at(k, 20)), m.memory.read(v if tree else v + 4, 8)))
    return ("tree" if tree else "ring"), out


def text_weights(form, rows):
    return "%s:%s" % (form, ",".join("%s=%d" % kv for kv in rows) or "none")


# ---------------------------------------------------------------- weights of a new tracked vote (0x4224130)
W_SCENARIOS = []


def w_scenario(nm, stakes, profiles, active, sform="rows", pform="rows", aform="rows"):
    W_SCENARIOS.append(dict(name=nm, stakes=stakes, profiles=profiles, active=active, sform=sform, pform=pform,
                            aform=aform))


FOUR = {0x10: 10, 0x20: 20, 0x30: 30, 0x40: 40}
SELF = {i: i for i in FOUR}
for sform in ("rows", "rows_wrapped", "tree", "tree1"):
    w_scenario("all_active_%s" % sform, FOUR, SELF, set(FOUR), sform=sform)
    w_scenario("half_active_%s" % sform, FOUR, SELF, {0x20, 0x40}, sform=sform)
for aform in ("rows_wrapped", "tree", "tree1"):
    w_scenario("active_form_%s" % aform, FOUR, SELF, {0x10, 0x30}, aform=aform)
w_scenario("profiles_tree", FOUR, SELF, {0x10, 0x40}, pform="tree")
w_scenario("no_stakes", {}, SELF, set(FOUR))
w_scenario("no_active", FOUR, SELF, set())
w_scenario("missing_profiles", FOUR, {0x10: 0x10, 0x40: 0x40}, set(FOUR))
w_scenario("missing_profiles_tree", FOUR, {0x20: 0x20}, set(FOUR), sform="tree", pform="tree")
w_scenario("shared_signer", FOUR, {0x10: 0x77, 0x20: 0x77, 0x30: 0x30, 0x40: 0x41}, {0x77, 0x41})
w_scenario("signer_is_other_owner", FOUR, {0x10: 0x20, 0x20: 0x10, 0x30: 0x31, 0x40: 0x40}, {0x10})
w_scenario("zero_and_max", {0x10: 0, 0x20: (1 << 64) - 1, 0x30: 1}, {0x10: 0x10, 0x20: 0x20, 0x30: 0x30},
           {0x10, 0x20, 0x30})
w_scenario("active_not_staked", {0x10: 5}, {0x10: 0x10, 0x20: 0x20}, {0x20, 0x30})
for n in (63, 64, 65, 100):
    stakes = {i: 1000 + i for i in range(1, n + 1)}
    w_scenario("rows_%d" % n, stakes, {i: i for i in stakes}, set(stakes), sform="tree" if n > 64 else "rows")
stakes = {i: 2000 + i for i in range(1, 81)}
w_scenario("tree_80_keep_64", stakes, {i: i for i in stakes}, set(range(1, 65)), sform="tree")
w_scenario("tree_80_keep_65", stakes, {i: i for i in stakes}, set(range(1, 66)), sform="tree")
w_scenario("tree_80_odd", stakes, {i: i for i in stakes}, set(range(1, 81, 2)), sform="tree1", pform="tree")

W_HEADER = "scenario\tstakes\tprofiles\tactive\tweights\tactive_calls\tfrees"


def w_names(d):
    return ",".join("o%02x=%d" % (k, v) for k, v in sorted(d.items())) or "none"


def p_names(d):
    return ",".join("o%02x>s%02x" % kv for kv in sorted(d.items())) or "none"


def a_names(members, prefix="s"):
    return ",".join("%s%02x" % (prefix, i) for i in sorted(members)) or "none"


def w_row(run, sc):
    run.reset(sc)
    ret = run.m.run(WEIGHTS, {RDI: OUT, RSI: MODE, RDX: STAKING})
    if ret != OUT:
        raise Halt("return value")
    form, rows = read_weights(run.m, OUT)
    if [r[0] for r in rows] != sorted(r[0] for r in rows):
        raise Halt("weights out of order")
    return [sc["name"], "%s:%s" % (sc["sform"], w_names(sc["stakes"])), "%s:%s" % (sc["pform"], p_names(sc["profiles"])),
            "%s:%s" % (sc["aform"], a_names(sc["active"])), text_weights(form, rows), str(run.active_calls),
            str(run.frees)]


def w_table(image, real, patches=None, keep=None):
    run = Run(image, real, patches)
    if keep is not None:
        keep.append(run)
    lines = [W_HEADER]
    for sc in W_SCENARIOS:
        try:
            lines.append("\t".join(w_row(run, sc)))
        except Halt as e:
            lines.append("%s\thalt:%s" % (sc["name"], e))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- the tracker chain on vote sequences
C_SCENARIOS = []
BASE = dict(stakes=FOUR, profiles=SELF, active=set(FOUR), set=sorted(FOUR), second=0.25, sform="rows",
            pform="rows", aform="rows")


def c_scenario(nm, steps, **kw):
    sc = dict(BASE, name=nm, steps=steps)
    sc.update(kw)
    C_SCENARIOS.append(sc)


c_scenario("ascending", ["o10:k1", "o20:k1", "o30:k1", "o40:k1"])
c_scenario("descending", ["o40:k1", "o30:k1", "o20:k1", "o10:k1"])
c_scenario("repeat_voter", ["o40:k1", "o40:k1", "o40:k1", "o30:k1", "o30:k1"])
c_scenario("inactive_signer", ["o10:k1", "o40:k1", "o10:k1", "o20:k1", "o30:k1"], active={0x20, 0x30, 0x40})
c_scenario("missing_profile", ["o10:k1", "o40:k1", "o30:k1"], profiles={0x20: 0x20, 0x30: 0x30, 0x40: 0x40})
c_scenario("shared_signer", ["o10:k1", "o20:k1", "o40:k1"],
           profiles={0x10: 0x77, 0x20: 0x77, 0x30: 0x30, 0x40: 0x40}, active={0x77, 0x40})
c_scenario("snapshot_at_creation", ["o40:k1", "stake:o10=1000", "o30:k1", "o30:k2", "o40:k2", "o10:k2"])
c_scenario("active_edit_after_creation", ["o40:k1", "active:-40", "o30:k1", "o40:k2", "o30:k2"])
c_scenario("two_keys", ["o40:k1", "o40:k2", "o30:k2", "o30:k1", "o20:k1", "o20:k2"])
c_scenario("second_empty_set", ["o40:k1", "o30:k1", "o20:k1", "o10:k1"], set=[])
c_scenario("second_zero_empty_set", ["o40:k1", "o30:k1", "o20:k1"], set=[], second=0.0)
c_scenario("second_edit_new_entries", ["o40:k1", "o30:k1", "second:0", "o40:k2", "o30:k2", "o20:k1"], set=[])
c_scenario("second_half", ["o40:k1", "o30:k1", "o20:k1", "o10:k1"], second=0.5)
c_scenario("set_not_owners", ["o40:k1", "o30:k1", "o20:k1"], set=[0x11, 0x21, 0x31, 0x41])
c_scenario("set_partial", ["o40:k1", "o30:k1", "o20:k1"], set=[0x10, 0x20])
c_scenario("zero_stakes", ["o10:k1", "o20:k1", "o30:k1", "o40:k1"], stakes={i: 0 for i in FOUR})
c_scenario("stake_overflow", ["o10:k1", "o20:k1", "o30:k1"],
           stakes={0x10: 1 << 63, 0x20: 1 << 63, 0x30: 1, 0x40: 1})
c_scenario("staked_without_profile_voter", ["o50:k1", "o40:k1", "o50:k1", "o30:k1"],
           stakes={**FOUR, 0x50: 1000})
c_scenario("stake_tree", ["o40:k1", "o30:k1", "o20:k1"], sform="tree", pform="tree", aform="tree1")
MANY = {i: 1 for i in range(1, 71)}
c_scenario("seventy_equal", ["o%02x:k1" % i for i in range(1, 49)], stakes=MANY, profiles={i: i for i in MANY},
           active=set(MANY), set=sorted(MANY), sform="tree")

C_HEADER = "scenario\tstep\taction\tresult\tentries\tentry\tround\tactive_calls"


def round_text(m, v):
    r = m.memory.read
    if r(v + 0x18, 8) == MIN:
        raise Halt("round map converted to a B-tree")
    rounds = record.read_map(m, v + 0x18, None, 0x28, 0)
    if not rounds:
        return "none"
    if len(rounds) != 1:
        raise Halt("more than one round")
    rnd = rounds[0][0]
    recs = record.read_map(m, rnd, None, 0x40, 0)
    if len(recs) != 1:
        raise Halt("round holds %d records" % len(recs))
    rec = recs[0][0]

    def members(at):
        got = [name(m.memory.bytes_at(k, 20)) for k, _ in record.read_map(m, at, weight.SET, 0x14, 0x14)]
        if got != sorted(got):
            raise Halt("record set out of order")
        return ",".join(got) or "-"
    return "pending=%d;validators=%s;signers=%s" % (r(rnd + 0x20, 1), members(rec), members(rec + 0x20))


def entry_text(m, v):
    form, rows = read_weights(m, v + 0x48)
    wt = text_weights(form, rows)
    f, second = struct.unpack("<d", m.memory.bytes_at(v + 0x68, 8))[0], \
        struct.unpack("<d", m.memory.bytes_at(v + 0x38, 8))[0]
    return "weights=%s;fraction=%r;second=%r;finished=%d" % (wt, f, second, m.memory.read(v + 0x7C, 1))


def c_rows(run, sc):
    m = run.m
    run.reset(sc)
    w = m.memory.write
    w(STAKING + 0x35C, 1, 1)                     # admission bypass (RE-010-node115-vote-tracker-admission)
    m.memory.put_bytes(TRACKER_AT, bytes([0x66]) * 0x80)
    w(TRACKER_AT + 0x40, 1, 1)                   # tracker enabled
    m.memory.put_bytes(TRACKER_AT + 0x30, struct.pack("<dd", sc["second"], 1.75))
    record.put_map(run.heap, TRACKER_AT, "rows", [], record.MAP, record.ROW)
    (y, o), secs, nanos = record.NORMAL_TIME
    m.memory.put_bytes(TIME, struct.pack("<III", record.ymdf(y, o), secs, nanos))
    out = [["-", "setup", "stakes=%s:%s;profiles=%s:%s;active=%s:%s;set=%s;second=%r" % (
        sc["sform"], w_names(sc["stakes"]), sc["pform"], p_names(sc["profiles"]), sc["aform"], a_names(sc["active"]),
        a_names(sc["set"], "o"), sc["second"]), "-", "-", "-", "-"]]
    for i, step in enumerate(sc["steps"]):
        kind, _, arg = step.partition(":")
        if kind == "stake":
            who, val = arg.split("=")
            sc["stakes"] = {**sc["stakes"], int(who[1:], 16): int(val)}
            run.put_staking(sc)
            out.append([str(i), step, "edit", "-", "-", "-", "-"])
            continue
        if kind == "active":
            sc["active"] = set(sc["active"]) - {int(arg[1:], 16)}
            out.append([str(i), step, "edit", "-", "-", "-", "-"])
            continue
        if kind == "second":
            m.memory.put_bytes(TRACKER_AT + 0x30, struct.pack("<d", float(arg)))
            out.append([str(i), step, "edit", "-", "-", "-", "-"])
            continue
        voter, text = addr(int(kind[1:], 16)), arg.encode()
        m.memory.put_bytes(VOTER_AT, voter)
        m.memory.put_bytes(CLONE, record.text_key(run.heap, record.D_WORD, text))
        m.memory.put_bytes(OUT, bytes([0xEE]) * 0x70)
        before = run.active_calls
        ret = m.run(TRACKER, {RDI: OUT, RSI: TRACKER_AT, RDX: MODE, RCX: TIME, R8: VOTER_AT, R9: CLONE},
                    stack=(STAKING,))
        if ret != OUT:
            raise Halt("return value")
        reply = m.memory.read(OUT, 2)
        result = ("ok:%d" % m.memory.read(OUT + 2, 1)) if reply == 0x1A2 else "err:%#x" % reply
        rows = record.read_map(m, TRACKER_AT, record.MAP, record.ROW, record.KEY)
        found = [v for k, v in rows if m.memory.bytes_at(m.memory.read(k + 0x10, 8), m.memory.read(k + 0x18, 8))
                 == text]
        ent, rnd = ("-", "-") if not found else (entry_text(m, found[0]), round_text(m, found[0]))
        out.append([str(i), step, result, str(len(rows)), ent, rnd, str(run.active_calls - before)])
    return out


def c_table(image, real, patches=None, keep=None):
    run = Run(image, real, patches)
    if keep is not None:
        keep.append(run)
    lines = [C_HEADER]
    for sc in C_SCENARIOS:
        try:
            for row in c_rows(run, dict(sc)):
                lines.append("\t".join([sc["name"]] + row))
        except Halt as e:
            lines.append("%s\thalt:%s" % (sc["name"], e))
    return "\n".join(lines) + "\n"


def discover(image, entry_rows, tab=None):
    """Development aid: grow the interpreted set until no scenario stops on an unmodelled call."""
    real = set(entry_rows)
    while True:
        text = (tab or w_table)(image, real)
        missing = set()
        rel = image.relative()
        for line in text.splitlines():
            if "unmodelled call to" in line:
                missing.add(int(line.split("unmodelled call to ")[1].split()[0], 16))
            elif "unmodelled indirect call at" in line:
                va = int(line.split("unmodelled indirect call at ")[1].split()[0], 16)
                code = image.blob[image.offset(va):image.offset(va) + 6]
                if code[:2] != b"\xff\x15":
                    raise SystemExit(line)
                missing.add(rel[va + 6 + struct.unpack("<i", code[2:])[0]])
        if not missing:
            return real, text
        print("adding", " ".join("%#x" % x for x in sorted(missing)))
        real |= missing


def chain_real():
    return set(WEIGHTS_REAL) | set(record.REAL) | set(record.CHRONO_SLOTS.values()) | set(quorum.REAL) | {TRACKER}


WITNESS = {
    0x4224150: "ff15b24b2c02",           # call *0x64e8d08              active-signer map (0x4224b30)
    0x4224160: "7124",                   # jno                          stake map +0x10 is a ring (else B-tree)
    0x4224227: "e8e487b8ff",             # call 0x3daca10               collect accepted (owner, stake) rows
    0x4224239: "e84217aaff",             # call 0x3cc5980               sorted map from the rows
    0x3DACAAD: "488b4a08",               # mov 0x8(%rdx),%rcx           current stake: second word of the value
    0x3DACAD4: "e8f7374800",             # call 0x42302d0               active-signer predicate
    0x3DACC83: "4c8b7208",               # mov 0x8(%rdx),%r14           same word on later rows
    0x4230307: "ff153b4c2b02",           # call *0x64e4f48              profile signer (0x3c3f5a0)
    0x423030D: "66817c2450a201",         # cmpw $0x1a2,0x50(%rsp)       lookup Ok, else false
    0x42303EF: "0f94c0",                 # sete %al                     ring active map: signer found
    0x42303F4: "b001",                   # mov $0x1,%al                 B-tree active map: signer found
    0x3CC59BE: "4883fa40",               # cmp $0x40,%rdx               ring up to 64 rows, B-tree above
    0x3691D9E: "ff156c6fe502",           # call *0x64e8d10              tracker: weights struct for a new entry
    0x3691F51: "e80ac58700",             # call 0x3f0e460               tracker: add the vote
}
# name, {va: (old, new)}. Each must change weights.tsv or chain.tsv; main() prints both counts.
CONTROLS = (
    ("ring_form_jo", {0x4224160: (0x71, 0x70)}),
    ("minimum_word_first_row", {0x3DACAB0: (0x08, 0x00)}),
    ("minimum_word_later_rows", {0x3DACC86: (0x08, 0x00)}),
    ("profile_ok_0x1a3", {0x4230312: (0xA2, 0xA3)}),
    ("ring_signer_inverted", {0x42303F0: (0x94, 0x95)}),
    ("tree_signer_false", {0x42303F5: (0x01, 0x00)}),
    ("ring_limit_63", {0x3CC59C1: (0x40, 0x3F)}),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--discover", action="store_true", help="development aid: print the callee sets found")
    args = ap.parse_args()
    image = load_image()
    blob = image.blob
    print("target", SHA256)
    if args.discover:
        real, text = discover(image, (WEIGHTS, 0x3C3F5A0, 0x36F7770))
        print(" ".join("%#x" % x for x in sorted(real)))
        real2, _ = discover(image, chain_real(), c_table)
        print("chain adds:", " ".join("%#x" % x for x in sorted(real2 - chain_real())) or "nothing")
        return
    rel = image.relative()
    for slot, target in ((WEIGHTS_SLOT, WEIGHTS), (ACTIVE_SLOT, ACTIVE), (0x64E4F48, 0x3C3F5A0),
                         (0x64E9330, 0x36F7770)):
        if rel.get(slot) != target:
            raise SystemExit("slot %#x" % slot)
        print("RELATIVE slot %#x -> %#x" % (slot, target))
    s, e = image.exact_fde(WEIGHTS)
    if e - s != WEIGHTS_SIZE:
        raise SystemExit("0x4224130 FDE")
    s, e = image.exact_fde(TRACKER)
    if e - s != TRACKER_SIZE:
        raise SystemExit("0x3691520 FDE")
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        if blob[image.offset(va):image.offset(va) + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    keep = []
    wtext = w_table(image, WEIGHTS_REAL, keep=keep)
    ctext = c_table(image, chain_real(), keep=keep)
    for label, text in (("weights", wtext), ("chain", ctext)):
        if "halt:" in text:
            raise SystemExit("a %s scenario halted:\n%s" % (label, text))
    for label, real, run in (("weights", WEIGHTS_REAL, keep[0]), ("chain", chain_real(), keep[1])):
        entered = sorted(va for va in real if va in run.m.seen)
        sizes = []
        for va in entered:
            s, e = image.exact_fde(va)
            if s != va:
                raise SystemExit("%#x is not an FDE start" % va)
            sizes.append("%#x:%d" % (va, e - s))
        print("%s: %d functions entered (exact FDE starts): %s" % (label, len(entered), " ".join(sizes)))
        if label == "weights" and len(entered) != len(WEIGHTS_REAL):
            raise SystemExit("a weights callee is not entered")
    for nm, patch in CONTROLS:
        for va, (old, _new) in patch.items():
            if blob[image.offset(va)] != old:
                raise SystemExit("control %s: byte at %#x is %#x" % (nm, va, blob[image.offset(va)]))
        patches = {va: new for va, (_old, new) in patch.items()}
        counts = []
        for text, fn, real in ((wtext, w_table, WEIGHTS_REAL), (ctext, c_table, chain_real())):
            mutated = fn(image, real, patches)
            a, b = text.splitlines(), mutated.splitlines()
            counts.append(sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b)))
        if not any(counts):
            raise SystemExit("control %s undetected" % nm)
        print("control %-26s %s changes weights %d, chain %d rows" % (
            nm, " ".join("%#x:%#04x->%#04x" % (va, o, n) for va, (o, n) in patch.items()), *counts))
    wbody = wtext.splitlines()[1:]
    cbody = [r.split("\t") for r in ctext.splitlines()[1:]]
    results = {}
    for r in cbody:
        if r[2] != "setup":
            results[r[3]] = results.get(r[3], 0) + 1
    print("weights scenarios: %d; chain scenarios: %d, rows: %d (%s)" % (
        len(wbody), len(C_SCENARIOS), len(cbody), ", ".join("%s %d" % kv for kv in sorted(results.items()))))
    for path, text in ((WEIGHTS_TABLE, wtext), (CHAIN_TABLE, ctext)):
        if args.write:
            path.write_text(text)
            print("wrote", path.relative_to(ROOT))
        elif path.read_text() != text:
            raise SystemExit("%s differs from the derived table" % path.name)
        else:
            print(path.name, "matches")


if __name__ == "__main__":
    main()
