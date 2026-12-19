#!/usr/bin/env python3
"""RE-010 #3924: the node #115 l1 vote tracker chain with the live active-signer builder 0x4224b30 interpreted.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the GOT binding 0x64e8d08 -> 0x4224b30, its exact FDE extent and the witness instructions;
* chain.tsv: the tracker 0x3691520 run from entry to return once per vote on one tracker that starts empty, as in
  RE-010-node115-vote-tracker-weights, but with the active-signer builder 0x4224b30 interpreted as well (at
  0x369196d and, for a new entry, inside 0x4224130 at 0x4224150). The live call passes the staking state itself as
  the stake-history row: row cap at staking +0x00 (tag byte, value +0x08), stakes at +0x10, records/profiles at
  +0xd0, delegations at +0xf0, self-delegation minimum at +0x308. Stubbed: the chain's protected-key lookup
  0x46f3fc0 (slot 0x64e5be8, chains other than 3), which answers the scenario's BTreeSet, the prefix query
  0x3f0ed80 (false), the vote drop 0x36dfda0, memcmp/memcpy, a bump allocator and the panic entries. For chain 3
  the protected set is read from the OnceLock at 0x64fdb90 (state word 0x64fdba8 = 0, complete);
* the setup row of every scenario: 0x4224b30 called directly as (out, staking, chain, staking); its output must equal
  the Python mirror of node115-staking's select_epoch_owners + signer_weights
  (RE-008-i3928-signer-weights-emulation/emulate.py `model`);
* corruption controls: each patched byte must change chain.tsv.

Without --write the derived table must equal chain.tsv byte for byte; --write regenerates it. Standard library only.

    python3 research/work-items/RE-010-node115-vote-tracker-live-signers/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, load_image  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Both are pinned by their packets' MANIFEST.sha256.
tw = _load("vote_tracker_weights", "RE-010-node115-vote-tracker-weights/verify.py")   # chain harness, layouts
sw = _load("signer_weights_emulation", "RE-008-i3928-signer-weights-emulation/emulate.py")  # 0x4224b30 callees, model
record, weight = tw.record, tw.weight

TABLE = HERE / "chain.tsv"
ACTIVE, ACTIVE_SLOT, ACTIVE_END = 0x4224B30, 0x64E8D08, 0x42258C8
PROTECTED_FN, PROTECTED_SLOT = 0x46F3FC0, 0x64E5BE8
ONCE_SET, ONCE_STATE = 0x64FDB90, 0x64FDBA8
OUT, OUT2, VOTER_AT, STAKING = tw.OUT, tw.HEAP_BASE + 0x400, tw.VOTER_AT, tw.STAKING
TRACKER_AT, CLONE, TIME = tw.TRACKER_AT, tw.CLONE, tw.TIME
addr, signer_of, name = tw.addr, tw.signer_of, tw.name
U64 = (1 << 64) - 1
# Delegations at staking +0xf0: user -> (validator -> delegation); outer rows 0x38 (inner L1Map at +0x18), inner rows
# 0x30 with the amount at +0x18 (RE-008-i3928-signer-weights-emulation).
DELEG_ROW, INNER_ROW = 0x38, 0x30


def real_set():
    return tw.chain_real() | set(sw.REAL)


class Run(tw.Run):
    """The chain harness of RE-010-node115-vote-tracker-weights with 0x4224b30 interpreted."""

    def __init__(self, image, real, patches=None):
        super().__init__(image, real, patches)
        del self.m.slots[ACTIVE]
        self.m.slots[PROTECTED_FN] = self.protected

    def protected(self, mm):
        if mm.regs[RDI] != self.sc["mode"]:
            raise Halt("0x46f3fc0 argument")
        self.protected_calls += 1
        mm.regs[RAX] = self.pdesc

    def reset(self, sc):
        self.protected_calls = 0
        for at in (ONCE_SET, ONCE_SET + 8, ONCE_SET + 0x10, ONCE_STATE):
            self.m.memory.statics.pop(at, None)
        super().reset(sc)

    def put_staking(self, sc):
        m = self.m
        w = m.memory.write
        cap = sc["cap"]
        w(STAKING, 1, 0 if cap is None else 1)          # Option<usize> tag; the other bytes stay 0x77
        if cap is not None:
            w(STAKING + 8, 8, cap)
        pad = b"" if sc["sform"].startswith("tree") else bytes(4)
        items = [(addr(i), pad + struct.pack("<QQ", *sc["stakes"][i])) for i in sorted(sc["stakes"])]
        record.put_map(self.heap, STAKING + 0x10, sc["sform"], items, tw.STAKES, 0x28)
        keys = sorted(addr(i) for i in sc["set"])
        root, height = record.build_tree(self.heap, [(k, b"") for k in keys], weight.SET) if keys else (0, 0)
        w(STAKING + 0x30, 8, root)
        w(STAKING + 0x38, 8, height)
        w(STAKING + 0x40, 8, len(keys))
        prof = []
        for i in sorted(sc["profiles"]):
            v = bytearray([0x2C]) * 0x58
            v[0x3C:0x50] = key_of(sc["profiles"][i])
            prof.append((addr(i), bytes(4) + bytes(v)))
        record.put_map(self.heap, STAKING + 0xD0, "rows", prof, tw.PROFILES, 0x70)
        users = []
        for i in sorted(sc["self"]):
            inner = self.heap.take(0x20)
            record.put_map(self.heap, inner, "rows", [(addr(i), bytes(4) + struct.pack("<Q", sc["self"][i])
                                                        + bytes(0x10))], None, INNER_ROW)
            users.append((addr(i), bytes(4) + m.memory.bytes_at(inner, 0x20)))
        record.put_map(self.heap, STAKING + 0xF0, "rows", users, None, DELEG_ROW)
        w(STAKING + 0x308, 8, sc["min"])
        prot = sorted(addr(i) for i in sc["protected"])
        if len(prot) > 11:
            raise Halt("protected set larger than one leaf")
        leaf = 0
        if prot:
            leaf = self.heap.take(0xE8, 0)
            for j, k in enumerate(prot):
                m.memory.put_bytes(leaf + 8 + 20 * j, k)
            w(leaf + 0xE6, 2, len(prot))
        if sc["mode"] == 3:
            st = m.memory.statics
            st[ONCE_SET], st[ONCE_SET + 8], st[ONCE_SET + 0x10], st[ONCE_STATE] = leaf, 0, len(prot), 0
        else:
            self.pdesc = self.heap.take(0x20, 0)
            m.memory.put_bytes(self.pdesc, struct.pack("<QQQ", leaf, 0, len(prot)))


def key_of(spec):
    """A profile signer: an int is the signer address sXX, 'oXX' the owner address oXX."""
    return addr(int(spec[1:], 16)) if isinstance(spec, str) else signer_of(spec)


def key_name(spec):
    return spec if isinstance(spec, str) else "s%02x" % spec


def model_input(sc):
    """Input of the RE-008-i3928 Python mirror of select_epoch_owners + signer_weights."""
    return dict(active={addr(i): v for i, v in sc["stakes"].items()},
                records={addr(i): key_of(s) for i, s in sc["profiles"].items()},
                protected=[addr(i) for i in sc["protected"]], limit=sc["cap"], min=sc["min"],
                self={addr(i): v for i, v in sc["self"].items()})


def builder_map(run, sc):
    """Call 0x4224b30 directly on the live state; check it against the model; return its text."""
    m = run.m
    m.memory.put_bytes(OUT2, bytes([0xEE]) * 0x20)
    if m.run(ACTIVE, {RDI: OUT2, RSI: STAKING, RDX: sc["mode"], RCX: STAKING}) != OUT2:
        raise Halt("0x4224b30 return value")
    tree = m.memory.read(OUT2, 8) == tw.MIN
    got = {}
    for k, v in record.read_map(m, OUT2, tw.AMAP, 0x20, 20):
        got[m.memory.bytes_at(k, 20)] = m.memory.read(v if tree else v + 4, 8)
    want = sw.model(model_input(sc))
    if got != want:
        raise Halt("0x4224b30 output differs from the model")
    run.protected_calls = 0
    return "%s:%s" % ("tree" if tree else "ring", ",".join("%s=%d" % (name(k), v) for k, v in sorted(got.items()))
                      or "none")


# ---------------------------------------------------------------- scenarios
SCENARIOS = []
FOUR = {0x10: (10, 100), 0x20: (20, 200), 0x30: (30, 300), 0x40: (40, 400)}
BASE = dict(stakes=FOUR, profiles={i: i for i in FOUR}, cap=None, min=0, self={}, protected=(), set=sorted(FOUR),
            second=0.25, mode=4, sform="rows")


def scenario(nm, steps, **kw):
    sc = dict(BASE, name=nm, steps=steps)
    sc.update(kw)
    SCENARIOS.append(sc)


scenario("no_cap_all_selected", ["o10:k1", "o20:k1", "o30:k1", "o40:k1"])
scenario("cap_two", ["o10:k1", "o20:k1", "o40:k1", "o30:k1", "o10:k1"], cap=2)
scenario("cap_zero", ["o40:k1", "o30:k1"], cap=0)
scenario("cap_tie_lower_owner_first", ["o20:k1", "o10:k1"], stakes={0x10: (20, 100), 0x20: (20, 200), 0x30: (5, 300)},
         profiles={0x10: 0x10, 0x20: 0x20, 0x30: 0x30}, cap=1, set=[0x10])
scenario("stake_tree_cap_two", ["o10:k1", "o40:k1", "o30:k1"], cap=2, sform="tree")
scenario("stake_tree_leaf2", ["o20:k1", "o30:k1"], sform="tree1", min=25, self={0x20: 30, 0x30: 25, 0x40: 1})
scenario("cap_ranks_minimum_not_current", ["o40:k1", "o10:k1", "o20:k1", "o40:k1"],
         stakes={0x10: (50, 1), 0x20: (5, 5), 0x40: (10, 1000)}, profiles={0x10: 0x10, 0x20: 0x20, 0x40: 0x40},
         cap=1, set=[0x10])
scenario("self_delegation_minimum", ["o40:k1", "o10:k1", "o20:k1", "o30:k1"], min=25,
         self={0x10: 24, 0x20: 25, 0x30: 26})
scenario("protected_bypass_minimum", ["o10:k1", "o20:k1", "o20:k2"], min=25, protected=(0x10,))
scenario("protected_unregistered_key_admits_owner", ["o50:k1", "o40:k1", "o30:k1", "o50:k2"],
         stakes={**FOUR, 0x50: (60, 600)}, profiles={0x10: 0x10, 0x20: 0x20, 0x30: 0x30, 0x40: 0x40, 0x50: "o66"},
         min=25, protected=(0x10, 0x20, 0x30, 0x40, 0x66))
scenario("signer_shared_by_unselected_owner", ["o10:k1", "o40:k1", "o30:k1", "o20:k1"], cap=2,
         profiles={0x10: 0x40, 0x20: 0x20, 0x30: 0x30, 0x40: 0x40})
scenario("zero_scaled_weight_counts", ["o10:k1", "o20:k1"], stakes={0x10: (1, 500), 0x20: (1000000, 100)},
         profiles={0x10: 0x10, 0x20: 0x20}, set=[0x10, 0x20])
scenario("staked_without_record", ["o50:k1", "o40:k1", "o50:k1", "o30:k1"], stakes={**FOUR, 0x50: (60, 600)})
scenario("all_zero_minimums", ["o10:k1", "o20:k1", "o30:k1"], stakes={i: (0, v[1]) for i, v in FOUR.items()})
scenario("stake_edit_reranks_new_keys", ["o40:k1", "stake:o10=50/100", "o40:k2", "o10:k2", "o40:k1"], cap=1,
         set=[0x10, 0x40])
scenario("self_edit_admits", ["o30:k1", "self:o30=25", "o30:k1", "o40:k1"], min=25, self={0x40: 40})
scenario("cap_edit_admits", ["o30:k1", "cap:3", "o30:k1", "o40:k1", "cap:-", "o10:k1"], cap=1)
FORTY = {i: (i * 7 % 11, 1000 + i) for i in range(1, 41)}
scenario("forty_owners_cap_25", ["o%02x:k1" % i for i in (1, 2, 3, 4, 7, 8, 9, 13)], stakes=FORTY,
         profiles={i: i for i in FORTY}, cap=25, min=3, self={i: i % 7 for i in FORTY}, set=sorted(FORTY)[:8],
         protected=(0x02, 0x0B))
scenario("chain3_oncelock_protected", ["o20:k1", "o50:k1", "o10:k1", "o40:k1", "o30:k1"],
         stakes={**FOUR, 0x50: (60, 600)}, profiles={0x10: 0x10, 0x20: 0x20, 0x30: 0x30, 0x40: 0x40, 0x50: 0x50},
         min=25, protected=(0x10, 0x20, 0x30, 0x40), mode=3)
scenario("chain3_empty_protected", ["o10:k1", "o40:k1", "o30:k1"], cap=2, mode=3)

HEADER = "scenario\tstep\taction\tresult\tentries\tentry\tround\tactive_calls"


def names(d, fmt):
    return ",".join(fmt(k, v) for k, v in sorted(d.items())) or "none"


def setup_text(sc):
    return ";".join([
        "mode=%d" % sc["mode"], "cap=%s" % ("-" if sc["cap"] is None else sc["cap"]), "min=%d" % sc["min"],
        "protected=%s" % (",".join("o%02x" % i for i in sorted(sc["protected"])) or "none"),
        "stakes=%s:%s" % (sc["sform"], names(sc["stakes"], lambda k, v: "o%02x=%d/%d" % (k, *v))),
        "profiles=%s" % names(sc["profiles"], lambda k, v: "o%02x>%s" % (k, key_name(v))),
        "self=%s" % names(sc["self"], lambda k, v: "o%02x=%d" % (k, v)),
        "set=%s" % (",".join("o%02x" % i for i in sorted(sc["set"])) or "none"), "second=%r" % sc["second"]])


def rows(run, sc):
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
    out = [["-", "setup", setup_text(sc), "-", "active=" + builder_map(run, sc), "-", "-"]]
    for i, step in enumerate(sc["steps"]):
        kind, _, arg = step.partition(":")
        if kind in ("stake", "self", "cap"):
            if kind == "cap":
                sc["cap"] = None if arg == "-" else int(arg)
            else:
                who, val = arg.split("=")
                val = tuple(int(x) for x in val.split("/")) if kind == "stake" else int(val)
                sc[kind if kind == "self" else "stakes"] = {**sc[kind if kind == "self" else "stakes"],
                                                            int(who[1:], 16): val}
            run.put_staking(sc)
            out.append([str(i), step, "edit", "-", "active=" + builder_map(run, sc), "-", "-"])
            continue
        voter, text = addr(int(kind[1:], 16)), arg.encode()
        m.memory.put_bytes(VOTER_AT, voter)
        m.memory.put_bytes(CLONE, record.text_key(run.heap, record.D_WORD, text))
        m.memory.put_bytes(OUT, bytes([0xEE]) * 0x70)
        before = run.protected_calls
        ret = m.run(tw.TRACKER, {RDI: OUT, RSI: TRACKER_AT, RDX: sc["mode"], RCX: TIME, R8: VOTER_AT, R9: CLONE},
                    stack=(STAKING,))
        if ret != OUT:
            raise Halt("return value")
        reply = m.memory.read(OUT, 2)
        result = ("ok:%d" % m.memory.read(OUT + 2, 1)) if reply == 0x1A2 else "err:%#x" % reply
        trows = record.read_map(m, TRACKER_AT, record.MAP, record.ROW, record.KEY)
        found = [v for k, v in trows if m.memory.bytes_at(m.memory.read(k + 0x10, 8), m.memory.read(k + 0x18, 8))
                 == text]
        ent, rnd = ("-", "-") if not found else (tw.entry_text(m, found[0]), tw.round_text(m, found[0]))
        calls = "-" if sc["mode"] == 3 else str((run.protected_calls - before) // 2)
        out.append([str(i), step, result, str(len(trows)), ent, rnd, calls])
    return out


def table(image, real, patches=None, keep=None):
    run = Run(image, real, patches)
    if keep is not None:
        keep.append(run)
    lines = [HEADER]
    for sc in SCENARIOS:
        try:
            for row in rows(run, dict(sc)):
                lines.append("\t".join([sc["name"]] + row))
        except Halt as e:
            lines.append("%s\thalt:%s" % (sc["name"], e))
    return "\n".join(lines) + "\n"


WITNESS = {
    0x369196D: "ff159573e502",           # call *0x64e8d08              tracker: active-signer map (0x4224b30)
    0x4224150: "ff15b24b2c02",           # call *0x64e8d08              0x4224130: the same map again
    0x4224B4E: "4080fd03",               # cmp $0x3,%bpl                chain 3 reads the OnceLock set
    0x4224BAD: "ff1535102c02",           # call *0x64e5be8              other chains: protected keys (0x46f3fc0)
    0x4224CA0: "4080fd03",               # cmp $0x3,%bpl                second protected-set read
    0x4224CC9: "ff15190f2c02",           # call *0x64e5be8
    0x4224D17: "41807d0000",             # cmpb $0x0,(%r13)             row cap tag at row +0 (staking +0 here)
    0x4224D23: "7404",                   # je                           None: no cap (rcx = -1)
}
# name, {va: (old, new)}. Each must change chain.tsv.
CONTROLS = (
    ("cap_always_none", {0x4224D23: (0x74, 0xEB)}),
    ("self_delegation_jb_to_jbe", {0x3D5D8C3: (0x82, 0x86)}),
    ("protected_threshold_4_to_6", {0x4225410: (0x04, 0x06)}),
    ("chain_test_3_to_4", {0x4224B51: (0x03, 0x04), 0x4224CA3: (0x03, 0x04)}),
    ("rank_owner_tie_jns_to_js", {0x4362F75: (0x89, 0x88)}),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--discover", action="store_true", help="development aid: print callees missing from the set")
    args = ap.parse_args()
    image = load_image()
    blob = image.blob
    print("target", SHA256)
    if args.discover:
        real, _ = tw.discover(image, real_set(), table)
        print("adds:", " ".join("%#x" % x for x in sorted(real - real_set())) or "nothing")
        return
    rel = image.relative()
    for slot, target in ((ACTIVE_SLOT, ACTIVE), (PROTECTED_SLOT, PROTECTED_FN), (tw.WEIGHTS_SLOT, tw.WEIGHTS)):
        if rel.get(slot) != target:
            raise SystemExit("slot %#x" % slot)
        print("RELATIVE slot %#x -> %#x" % (slot, target))
    if image.exact_fde(ACTIVE) != (ACTIVE, ACTIVE_END):
        raise SystemExit("0x4224b30 FDE")
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        if blob[image.offset(va):image.offset(va) + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    keep = []
    real = real_set()
    text = table(image, real, keep=keep)
    if "halt:" in text:
        raise SystemExit("a scenario halted:\n%s" % text)
    run = keep[0]
    entered = sorted(va for va in real if va in run.m.seen)
    sizes = []
    for va in entered:
        s, e = image.exact_fde(va)
        if s != va:
            raise SystemExit("%#x is not an FDE start" % va)
        sizes.append("%#x:%d" % (va, e - s))
    print("%d functions entered (exact FDE starts): %s" % (len(entered), " ".join(sizes)))
    for va in (ACTIVE, tw.WEIGHTS, tw.TRACKER, tw.ADD):
        if va not in run.m.seen:
            raise SystemExit("%#x not entered" % va)
    for nm, patch in CONTROLS:
        for va, (old, _new) in patch.items():
            if blob[image.offset(va)] != old:
                raise SystemExit("control %s: byte at %#x is %#x" % (nm, va, blob[image.offset(va)]))
        mutated = table(image, real, {va: new for va, (_old, new) in patch.items()})
        a, b = text.splitlines(), mutated.splitlines()
        count = sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b))
        if not count:
            raise SystemExit("control %s undetected" % nm)
        print("control %-28s %s changes %d rows" % (
            nm, " ".join("%#x:%#04x->%#04x" % (va, o, n) for va, (o, n) in patch.items()), count))
    body = [r.split("\t") for r in text.splitlines()[1:]]
    results = {}
    for r in body:
        if r[2] != "setup" and r[3] != "edit":
            results[r[3]] = results.get(r[3], 0) + 1
    builds = sum(1 for r in body if r[2] == "setup" or r[3] == "edit")
    print("scenarios: %d, rows: %d, direct 0x4224b30 outputs equal to the model: %d, votes: %s" % (
        len(SCENARIOS), len(body), builds, ", ".join("%s %d" % kv for kv in sorted(results.items()))))
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("chain.tsv differs from the derived table")
    else:
        print("chain.tsv matches")


if __name__ == "__main__":
    main()
