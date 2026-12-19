#!/usr/bin/env python3
"""RE-010 #3924: node #115 vote add 0x3f0e460 of the l1 vote tracker, interpreted on vote sequences.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of 0x3f0e460, 0x368eeb0, 0x3686fc0, 0x41f7c40 and every other interpreted callee, the GOT
  binding 0x64e8ce8 -> 0x430a340, the panic Location 0x6468b38 ("l1/src/raw_signature_tracker.rs", line 231) and
  the witness instructions;
* cases.tsv: every scenario starts from the raw signature tracker value that 0x3f0e380 builds for a new tracked
  vote (name, empty round map at +0x18, second fraction f64 at +0x38, f64 at +0x40) with the weights struct at +0x48
  (L1Map<Address, u64> and the quorum fraction at +0x68), and calls 0x3f0e460 once per vote with the arguments the
  tracker 0x3691520 passes at 0x3691f39..0x3691f51 (value, the pair [1, voter, 1, voter], value + 0x48, and a pointer
  to the staking word whose +0x30 is a BTreeSet<Address>). Interpreted, not stubbed: 0x3f0e460 and everything it
  reaches (37 callees, listed by main()). Stand-ins: memcmp/memcpy (byte operations), the allocator (a bump heap),
  free (recorded) and the panic entries (halt);
* corruption controls: each patched byte must change the table.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it. Standard library only.

    python3 research/work-items/RE-010-node115-vote-add-quorum/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import HEAP_BASE, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, load_image  # noqa: E402


def _load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


record = _load("vote_tracker_record", "RE-010-node115-vote-tracker-record")   # map and tree builders, readers
weight = _load("vote_quorum_weight", "RE-010-node115-vote-quorum-weight")      # voter-set node layout

TABLE = HERE / "cases.tsv"
START = 0x3F0E460
SIZES = {0x3F0E460: 520, 0x368EEB0: 2943, 0x3686FC0: 766, 0x41F7C40: 1012, 0x451F3B0: 425}
STAKE_SLOT, STAKE = 0x64E8CE8, 0x430A340
# Everything 0x3f0e460 reaches on these scenarios, interpreted (exact FDE starts).
REAL = (0x3F0E460, 0x368EEB0, 0x3686FC0, 0x41F7C40, 0x451F3B0, 0x430A340, 0x4351890, 0x37C5980, 0x4553FD0,
        0x37C4430, 0x35BE880, 0x4351A50, 0x3CCC050, 0x3F184C0, 0x4547AD0, 0x455FFD0, 0x43BBC60, 0x43BD550,
        0x45750A0, 0x3CCDCB0, 0x36E2EB0, 0x3E4AA90, 0x3F17750, 0x45470E0, 0x455D5A0, 0x43BBB80, 0x4578220, 0x3DB3FF0, 0x39094E0,
        0x3CE23D0, 0x4555910, 0x454D370, 0x4560D60, 0x43BC600, 0x4579B30, 0x3547170, 0x436EBB0, 0x4587AB0)
IMPORTS = {"memcmp": 0x64DFB50, "memcpy": 0x64DF508, "memmove": 0x64DF568, "bcmp": 0x64DF9F8}
# Allocator words (C allocator entry points): malloc(size), realloc(ptr, size), aligned realloc(ptr, size, align),
# aligned alloc(size, align), free(ptr, ...). 0x43bd550 (finish_grow) picks the variant.
ALLOC, REALLOC, REALLOC_ALIGNED, ALLOC_ALIGNED, FREE = 0x64DF480, 0x64DF588, 0x64DF580, 0x64DF590, 0x64DF4A0
PANICS = (0x64DF490, 0x64DF498, 0x64DF4C0, 0x64DF520, 0x64DF848, 0x64DF770, 0x64DF830)
LOCATION, LOCATION_FILE = 0x6468B38, 0x44E7FD
MIN = 0x8000000000000000

VALUE, PAIR, STAKING_WORD, STAKING = HEAP_BASE + 0x400, HEAP_BASE + 0x600, HEAP_BASE + 0x700, HEAP_BASE + 0x800
# Round element 0x28: VecDeque of records (cap, ptr, head, len) and the pending byte at +0x20.
# Record element 0x40: two L1Set<Address> (compact rows of 0x14 or B-tree with the voter-set node layout).
ROUND, RECORD = 0x28, 0x40

MEMBERS = [bytes([0x10 + 4 * i]) + bytes(range(1, 20)) for i in range(48)]
NAMES = {a: "a%d" % i for i, a in enumerate(MEMBERS)}
OUTSIDER = bytes([0x05]) + bytes(range(1, 20))
NAMES[OUTSIDER] = "x"
FRACTIONS = {"2/3": 2.0 / 3.0, "nan": float("nan")}


def frac(text):
    return FRACTIONS[text] if text in FRACTIONS else float(text)


def member(name):
    return OUTSIDER if name == "x" else MEMBERS[int(name[1:])]


SCENARIOS = []


def scenario(name, weights, steps, fraction="2/3", second="0.25", vset=None, wform="rows", sform="set"):
    """weights {index: stake}; vset: indices of the staking +0x30 set (default: the weighted members);
    steps: voter names, or 'w=<f>' (weights fraction +0x68) / 's=<f>' (second fraction +0x38) edits."""
    SCENARIOS.append(dict(name=name, weights=weights, steps=steps, fraction=fraction, second=second,
                          vset=sorted(weights) if vset is None else vset, wform=wform, sform=sform))


FOUR = {0: 10, 1: 20, 2: 30, 3: 40}
for wform in ("rows", "rows_wrapped", "tree", "tree1"):
    scenario("ascending_%s" % wform, FOUR, ["a0", "a1", "a2", "a3"], wform=wform)
    scenario("descending_%s" % wform, FOUR, ["a3", "a2", "a1", "a0"], wform=wform)
for sform in ("set", "set1"):
    scenario("signer_set_%s" % sform, FOUR, ["a3", "a1", "a2"], sform=sform)
scenario("repeat_voter", FOUR, ["a3", "a3", "a3", "a2", "a2"])
scenario("exact_two_thirds", {0: 1, 1: 1, 2: 1}, ["a0", "a1", "a2"])
scenario("outsider_votes", FOUR, ["x", "a3", "x", "a2"])
scenario("outsider_only", FOUR, ["x", "x"])
scenario("single_validator", {0: 5}, ["a0", "a0"])
scenario("zero_stake_voter", {0: 0, 1: 1}, ["a0", "a1"])
scenario("fraction_0_05", {0: 5, 1: 95}, ["a0", "a1"], fraction="0.05")
scenario("fraction_0_05_over", {0: 6, 1: 94}, ["a0", "a1"], fraction="0.05")
scenario("fraction_nan", FOUR, ["a0", "a1", "a2", "a3"], fraction="nan")
scenario("fraction_negative", FOUR, ["x", "a0"], fraction="-1")
# Second condition 0x41f7c40 on the staking +0x30 set and the f64 at value +0x38.
scenario("second_zero_bypass", FOUR, ["a3", "a2"], second="0", vset=[])
scenario("second_half_blocks", {0: 1}, ["a0", "a1", "a2", "a3"], fraction="0.5", second="0.5",
         vset=[0, 1, 2, 3])
scenario("second_signer_not_weighted", {0: 1}, ["a1", "a2", "a0"], fraction="0.5", second="0.5",
         vset=[0, 1, 2, 3])
scenario("second_nan", FOUR, ["a0", "a1", "a2", "a3"], second="nan")
scenario("second_negative_empty", FOUR, ["a3", "a2"], second="-1", vset=[])
scenario("second_one_all", FOUR, ["a0", "a1", "a2", "a3"], second="1")
scenario("second_outside_set", FOUR, ["a3", "a2", "a1"], second="0.5", vset=[0, 4, 5, 6])
scenario("second_tree_set", {0: 1}, ["a%d" % i for i in range(1, 8)] + ["a0"], fraction="0.5", second="0.5",
         vset=list(range(14)), sform="set1")
# Edits between votes (rows with result "edit"): a quorum already met before a vote never fires.
scenario("lowered_fires_next", FOUR, ["a0", "w=0.05", "a1", "a2", "a3"])
scenario("lowered_then_new", FOUR, ["a0", "a1", "w=0.25", "a2", "a3"])
scenario("lowered_then_repeat", FOUR, ["a0", "a1", "w=0.25", "a1", "a0"])
scenario("second_lowered", FOUR, ["a2", "a3", "s=0", "a2", "a0"], second="1")
scenario("finished_then_raised", FOUR, ["a2", "a3", "w=0.9", "a0", "a1"])
# Many voters: the record sets grow past the compact-row limit.
MANY = {i: 1 for i in range(40)}
scenario("forty_equal", MANY, ["a%d" % i for i in range(40)], wform="tree")
scenario("forty_equal_rows", MANY, ["a%d" % i for i in range(39, -1, -1)])


def names(indices):
    """a0,a1,... with runs of three or more consecutive indices written a<i>..a<j>."""
    out, run = [], []
    for i in list(indices) + [None]:
        if run and (i is None or i != run[-1] + 1):
            out.append("a%d..a%d" % (run[0], run[-1]) if len(run) >= 3 else ",".join("a%d" % j for j in run))
            run = []
        if i is not None:
            run.append(i)
    return ",".join(out)


def read_set(m, at):
    """Names of an L1Set<Address> at `at` (compact rows of 0x14 or B-tree with the voter-set layout)."""
    rows = record.read_map(m, at, weight.SET, 0x14, 0x14)
    got = [m.memory.bytes_at(k, 20) for k, _ in rows]
    if any(a not in NAMES for a in got):
        raise Halt("unknown address in a record set")
    if got != sorted(got):
        raise Halt("record set out of key order")
    return ("x," if OUTSIDER in got else "") + names(int(NAMES[a][1:]) for a in got if a != OUTSIDER)


def state(m):
    rounds = record.read_map(m, VALUE + 0x18, None, ROUND, 0) if m.memory.read(VALUE + 0x18, 8) != MIN else None
    if rounds is None:
        raise Halt("round map converted to a B-tree")
    if not rounds:
        return "none"
    if len(rounds) != 1:
        raise Halt("more than one round")
    rnd = rounds[0][0]
    pending = m.memory.read(rnd + 0x20, 1)
    recs = record.read_map(m, rnd, None, RECORD, 0)
    if len(recs) != 1:
        raise Halt("round holds %d records" % len(recs))
    rec = recs[0][0]
    return "pending=%d;validators=%s;signers=%s" % (pending, read_set(m, rec) or "-", read_set(m, rec + 0x20) or "-")


class Run:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = Machine(image, patches)
        self.rel = image.relative()
        m = self.m
        self.stubs = {}
        for name, slot in IMPORTS.items():
            self.stubs[name] = 0x7700000000 + slot
            m.memory.statics[slot] = self.stubs[name]
        # Every GOT word keeps its RELATIVE target; a call through one reaches only REAL code or a hook below.
        for slot, target in self.rel.items():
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
            m.memory.copy(new, mm.regs[RDI], mm.regs[RSI])   # bump heap: the old block is followed by heap bytes
            self.reallocs += 1
            mm.regs[RAX] = new

        def alloc_aligned(mm):
            mm.regs[RAX] = self.heap.take(mm.regs[RDI], 0x4D)

        def free(mm):
            self.frees += 1

        def halt(why):
            def hook(mm):
                raise Halt(why)
            return hook

        m.slots = {self.stubs["memcmp"]: memcmp, self.stubs["bcmp"]: memcmp, self.stubs["memcpy"]: memcpy,
                   self.stubs["memmove"]: memcpy, self.rel[ALLOC]: alloc, self.rel[FREE]: free,
                   self.rel[REALLOC]: realloc, self.rel[REALLOC_ALIGNED]: realloc,
                   self.rel[ALLOC_ALIGNED]: alloc_aligned}
        for slot in PANICS:
            m.slots[self.rel[slot]] = halt("panic")
        m.real = frozenset(REAL)
        m.step_limit = 20000000

    def scenario(self, sc):
        m = self.m
        m.memory.reset()
        self.heap = record.Heap(m)
        self.frees = 0
        self.reallocs = 0
        w = m.memory.write
        v = bytearray([0x3E]) * 0x80
        struct.pack_into("<QQQ", v, 0, 15, 0x79D37C, 15)          # name String (not touched here)
        struct.pack_into("<QQQQ", v, 0x18, 0, 8, 0, 0)            # empty round map, as 0x3f0e380 builds it
        struct.pack_into("<dd", v, 0x38, frac(sc["second"]), 1.75)
        m.memory.put_bytes(VALUE, bytes(v))
        pad = b"" if sc["wform"].startswith("tree") else bytes(4)
        items = [(MEMBERS[i], pad + s.to_bytes(8, "little")) for i, s in sorted(sc["weights"].items())]
        record.put_map(self.heap, VALUE + 0x48, sc["wform"], items, record.AMAP, 0x20)
        m.memory.put_bytes(VALUE + 0x68, struct.pack("<d", frac(sc["fraction"])))
        keys = sorted(MEMBERS[i] for i in sc["vset"])
        root, height = record.build_tree(self.heap, [(k, b"") for k in keys], weight.SET,
                                         max_leaf=11 if sc["sform"] == "set" else 2) if keys else (0, 0)
        w(STAKING + 0x30, 8, root)
        w(STAKING + 0x38, 8, height)
        w(STAKING + 0x40, 8, len(keys))
        w(STAKING_WORD, 8, STAKING + 0x30)          # the tracker passes &(staking + 0x30) (0x3691eef)
        out = []
        for i, step in enumerate(sc["steps"]):
            if step[:2] in ("w=", "s="):
                m.memory.put_bytes(VALUE + (0x68 if step[0] == "w" else 0x38), struct.pack("<d", frac(step[2:])))
                out.append((i, step, "edit", state(m)))
                continue
            a = member(step)
            m.memory.put_bytes(PAIR, b"\x01" + a + b"\x01" + a)
            ret = m.run(START, {RDI: VALUE, RSI: PAIR, RDX: VALUE + 0x48, RCX: STAKING_WORD})
            byte = ret & 0xFF
            out.append((i, step, "true" if byte == 1 else "false" if byte == 0 else "byte:%#x" % byte, state(m)))
        return out


HEADER = "scenario\tweights\tform\tfraction\tsecond\tstaking_set\tstep\tvote\tresult\tstate"


def table(image, patches=None):
    run = Run(image, patches)
    lines = [HEADER]
    for sc in SCENARIOS:
        stakes = sorted(set(sc["weights"].values()))
        wtext = ("%s=%d" % (names(sorted(sc["weights"])), stakes[0]) if len(stakes) == 1 and len(sc["weights"]) > 4
                 else ",".join("a%d=%d" % kv for kv in sorted(sc["weights"].items())))
        head = [sc["name"], wtext,
                "%s/%s" % (sc["wform"], sc["sform"]), sc["fraction"], sc["second"],
                names(sc["vset"]) or "none"]
        try:
            for i, step, result, st in run.scenario(sc):
                lines.append("\t".join(head + [str(i), step, result, st]))
        except Halt as e:
            lines.append("\t".join(head + ["-", "-", "halt:%s" % e, "-"]))
    return "\n".join(lines) + "\n"


WITNESS = {
    0x3F0E48E: "e81d0a78ff",             # call 0x368eeb0
    0x3F0E639: "0f95c0",                 # setne %al        returns "0x368eeb0 gave Some"
    0x368F064: "4080fe01",               # cmp $0x1,%sil    item kind: 0 weights map, 1 staking +0x30 set
    0x368F06C: "0f851e010000",           # jne 0x368f190    kind 0: look the voter up in the weights map
    0x368F4AA: "483d97080000",           # cmp $0x897,%rax  limit 2199 on the pending-record count
    0x368F53A: "807b2000",               # cmpb $0x0,0x20(%rbx)  round pending?
    0x368F558: "e8637affff",             # call 0x3686fc0   quorum before recording the voter
    0x368F5CC: "0f850efaffff",           # jne              met before (or not pending): no event
    0x368F5EA: "e8d179ffff",             # call 0x3686fc0   quorum after recording the voter
    0x368F5F7: "c6432000",               # movb $0x0,0x20(%rbx)  round no longer pending
    0x3F184E6: "c644245001",             # movb $0x1,0x50(%rsp)  a new round starts pending
    0x36870A8: "ff153a1ce602",           # call *0x64e8ce8  stake test 0x430a340 on the validators
    0x3687126: "7437",                   # je               stake test false: false
    0x3687208: "e8330ab700",             # call 0x41f7c40   second test on the signers
    0x41F7C52: "b001",                   # mov $0x1,%al     ...
    0x41F7C58: "660f2ec8",               # ucomisd          second fraction 0.0: true
    0x41F7FF3: "660f2edc",               # ucomisd %xmm4,%xmm3
    0x41F7FF7: "0f97c0",                 # seta             count > set.len * fraction
    0x4351B33: "807a2000",               # cmpb $0x0,0x20(%rdx)  count only pending rounds
    0x3CCC200: "4c89f9",                 # binary search without a key compare (unit key)
}
# name, patch {va: (old, new)}, whether the table must change. The limit control is negative: 0x4351a50 runs only
# when the round has no record yet (0x368f3e4 / 0x368f2fa), where no pending record exists to count, so even a
# limit of 0 changes no row.
LIMIT_0 = {0x368F4AC: (0x97, 0x00), 0x368F4AD: (0x08, 0x00)}
CONTROLS = (
    ("add_sete", {0x3F0E63A: (0x95, 0x94)}),
    ("kinds_swapped", {0x368F06D: (0x85, 0x84)}),
    ("before_check_inverted", {0x368F5CD: (0x85, 0x84)}),
    ("pending_kept", {0x368F5FA: (0x00, 0x01)}),
    ("new_round_not_pending", {0x3F184EA: (0x01, 0x00)}),
    ("stake_short_circuit_inverted", {0x3687126: (0x74, 0x75)}),
    ("second_zero_gives_false", {0x41F7C53: (0x01, 0x00)}),
    ("second_seta_to_setae", {0x41F7FF8: (0x97, 0x93)}),
    ("count_limit_0_only", LIMIT_0, False),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    blob = image.blob
    print("target", SHA256)
    rel = image.relative()
    if rel.get(STAKE_SLOT) != STAKE:
        raise SystemExit("slot 0x64e8ce8")
    print("RELATIVE slot 0x64e8ce8 -> 0x430a340")
    sizes = []
    for va in REAL:
        s, e = image.exact_fde(va)
        if va in SIZES and e - s != SIZES[va]:
            raise SystemExit("FDE size of %#x" % va)
        sizes.append("%#x:%d" % (va, e - s))
    print("interpreted (exact FDE starts, %d):" % len(sizes), " ".join(sizes))
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    loc = blob[image.offset(LOCATION):image.offset(LOCATION) + 0x18]
    fptr, flen, line, col = rel.get(LOCATION), struct.unpack_from("<Q", loc, 8)[0], *struct.unpack_from("<II", loc, 16)
    fname = blob[image.offset(fptr):image.offset(fptr) + flen].decode()
    if (fptr, fname, line) != (LOCATION_FILE, "l1/src/raw_signature_tracker.rs", 231):
        raise SystemExit("Location 0x6468b38")
    print("Location 0x6468b38: %s:%d:%d" % (fname, line, col))
    text = table(image)
    if "halt:" in text or "byte:" in text:
        raise SystemExit("a scenario halted:\n" + text)
    for name, patch, *expect in CONTROLS:
        expect = expect[0] if expect else True
        for va, (old, _new) in patch.items():
            if blob[image.offset(va)] != old:
                raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[image.offset(va)]))
        mutated = table(image, {va: new for va, (_old, new) in patch.items()})
        a, b = text.splitlines(), mutated.splitlines()
        changed = sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b))
        if bool(changed) != expect:
            raise SystemExit("control %s: %d rows changed, expected %s" % (name, changed,
                                                                         "some" if expect else "none"))
        print("control %-30s %s changes %d rows" % (
            name, " ".join("%#x:%#04x->%#04x" % (va, o, n) for va, (o, n) in patch.items()), changed))
    body = [r.split("\t") for r in text.splitlines()[1:]]
    print("scenarios: %d; rows: %d (votes %d: true %d, false %d; edits %d)" % (
        len(SCENARIOS), len(body), sum(r[8] != "edit" for r in body), sum(r[8] == "true" for r in body),
        sum(r[8] == "false" for r in body), sum(r[8] == "edit" for r in body)))
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    else:
        print("cases.tsv matches")


if __name__ == "__main__":
    main()
