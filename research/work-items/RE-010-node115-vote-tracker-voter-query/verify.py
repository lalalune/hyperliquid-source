#!/usr/bin/env python3
"""RE-010 #3924: node #115 per-entry voter query 0x3f0ed80 of the l1 vote tracker, interpreted.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of 0x3f0ed80 (1,376 B) and of the compact-set search 0x4555910 (492 B), and the witness
  instructions (including the tracker's call site 0x3691815..0x3691834, which passes [1, voter, 1, voter]);
* cases.tsv, in two parts:
  - synthetic: tracked values whose round map (value +0x18), record deque (round +0) and the two record sets
    (record +0 and +0x20) are written in every storage form (compact rows, wrapped rows, B-tree of height 0 or
    more, empty), then 0x3f0ed80 is called with the pair (tag, address, tag, address) for members, outsiders,
    None slots and crossed pairs;
  - built: tracked values produced by #115's own vote add 0x3f0e460 (the scenarios and machinery of
    RE-010-node115-vote-add-quorum), then queried for every weighted, set and outside address;
* corruption controls: each patched byte must change the table.

Interpreted, not stubbed: 0x3f0ed80 and 0x4555910 (and, for the built part, 0x3f0e460 with everything it reaches,
as listed by RE-010-node115-vote-add-quorum). Stand-ins: memcmp (byte compare), the allocator (bump heap).

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it. Standard library only.

    python3 research/work-items/RE-010-node115-vote-tracker-voter-query/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import HEAP_BASE, RAX, RDI, RSI, SHA256, Halt, load_image  # noqa: E402


def _load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


quorum = _load("vote_add_quorum", "RE-010-node115-vote-add-quorum")      # Run, scenarios, names, read_set
record = _load("vote_tracker_record", "RE-010-node115-vote-tracker-record")  # Heap, put_map, build_tree
weight = _load("vote_quorum_weight", "RE-010-node115-vote-quorum-weight")     # L1Set<Address> node layout

TABLE = HERE / "cases.tsv"
QUERY, SEARCH = 0x3F0ED80, 0x4555910
SIZES = {QUERY: 1376, SEARCH: 492}
MIN = 0x8000000000000000
VALUE, PAIR = quorum.VALUE, quorum.PAIR
# B-tree nodes of the two unit-keyed maps (keys are zero-sized): rounds 0x28 B at +8 (0x3f0ee0a), records 0x40 B
# at +0 (0x3f0ef67); lengths at +0x1c2 / +0x2ca, first edges at +0x1c8 / +0x2d0.
ROUNDS = dict(keys=0, kstride=0, vals=8, vstride=0x28, len=0x1C2, edges=0x1C8, parent=0, pidx=0x1C0,
              leaf=0x1C8, internal=0x228)
RECORDS = dict(keys=0, kstride=0, vals=0, vstride=0x40, len=0x2CA, edges=0x2D0, parent=0x2C0, pidx=0x2C8,
               leaf=0x2D0, internal=0x330)

MEMBERS = quorum.MEMBERS
OUTSIDE = {"x": quorum.OUTSIDER,                                   # below every member
           "y": bytes([0x12]) + bytes(range(1, 20)),               # between a0 and a1
           "z": bytes([0xFF]) + bytes(range(1, 20)),               # above every member
           "w": MEMBERS[1][:19] + bytes([0x14])}                   # a1 except byte 19


def addr(name):
    return OUTSIDE[name] if name in OUTSIDE else MEMBERS[int(name[1:])]


def listing(indices):
    return quorum.names(sorted(indices)) or "-"


SYNTHETIC = []


def synthetic(name, validators, signers, rounds="rows", records="rows", vform="rows", sform="rows", queries=None):
    SYNTHETIC.append(dict(name=name, validators=validators, signers=signers, rounds=rounds, records=records,
                          vform=vform, sform=sform, queries=queries))


V4, S4 = [0, 2, 5, 7], [2, 3, 7, 9]
for rounds in ("rows", "rows_wrapped", "tree"):
    for records in ("rows", "rows_wrapped", "tree"):
        synthetic("forms_%s_%s" % (rounds, records), V4, S4, rounds, records)
for vform in ("rows_wrapped", "tree", "tree1"):
    synthetic("validator_set_%s" % vform, V4, S4, vform=vform)
for sform in ("rows_wrapped", "tree", "tree1"):
    synthetic("signer_set_%s" % sform, V4, S4, sform=sform)
MANY = list(range(0, 40, 2))
synthetic("many_tree1", MANY, list(range(1, 40, 3)), vform="tree1", sform="tree1",
          queries=["a%d" % i for i in range(0, 40, 3)] + ["x", "z"])
synthetic("many_rows", MANY, list(range(1, 40, 3)), queries=["a%d" % i for i in range(0, 40, 3)] + ["x", "z"])
synthetic("validators_only", V4, [])
synthetic("signers_only", [], S4)
synthetic("record_sets_empty", [], [], queries=["a0", "x"])
synthetic("no_round_rows", V4, S4, rounds="none", queries=["a0", "a2", "a3"])
synthetic("no_round_tree", V4, S4, rounds="none_tree", queries=["a0", "a2", "a3"])
synthetic("no_record_rows", V4, S4, records="none", queries=["a0", "a2", "a3"])
synthetic("no_record_tree", V4, S4, rounds="tree", records="none_tree", queries=["a0", "a2", "a3"])
synthetic("no_record_rows_tree", V4, S4, records="none_tree", queries=["a0", "a2", "a3"])
synthetic("empty_tree_sets", [], [], vform="tree", sform="tree", queries=["a0"])

# Scenarios of RE-010-node115-vote-add-quorum whose final tracked value is queried (built by 0x3f0e460).
BUILT = ("ascending_rows", "ascending_tree1", "signer_set_set1", "outsider_votes", "outsider_only",
         "second_signer_not_weighted", "second_outside_set", "second_tree_set", "forty_equal", "forty_equal_rows")


def query_pairs(names):
    """Both slots Some(voter), then each slot alone, then neither; the None slot still carries the voter's bytes."""
    out = []
    for n in names:
        out += [(1, n, 1, n), (1, n, 0, n), (0, n, 1, n), (0, n, 0, n)]
    return out


def crossed(validators, signers):
    """Crossed pairs: a validator-only member in the signer slot and a signer-only member in the validator slot."""
    v_only = [i for i in validators if i not in signers]
    s_only = [i for i in signers if i not in validators]
    out = []
    if v_only and s_only:
        a, b = "a%d" % v_only[0], "a%d" % s_only[0]
        out += [(1, a, 1, b), (1, b, 1, a), (1, "x", 1, a), (1, "x", 1, b), (1, b, 1, "x"), (1, a, 1, "x")]
    return out


def show(t1, a1, t2, a2):
    return "v=%s,s=%s" % (a1 if t1 else "-", a2 if t2 else "-")


class Query:
    def __init__(self, image, patches=None):
        self.run = quorum.Run(image, patches)
        self.m = self.run.m
        self.m.real = frozenset(set(quorum.REAL) | {QUERY, SEARCH})

    def ask(self, t1, a1, t2, a2):
        self.m.memory.put_bytes(PAIR, bytes([t1]) + addr(a1) + bytes([t2]) + addr(a2))
        ret = self.m.run(QUERY, {RDI: VALUE, RSI: PAIR}) & 0xFF
        return {0: "false", 1: "true"}.get(ret, "byte:%#x" % ret)

    def header(self, heap, at, form, items, layout, row):
        if form in ("none", "none_tree"):
            w = self.m.memory.write
            w(at, 8, 0 if form == "none" else MIN)
            w(at + 8, 8, 8 if form == "none" else 0)
            w(at + 0x10, 8, 0)
            w(at + 0x18, 8, 0)
            return
        record.put_map(heap, at, form, items, layout, row)

    def build(self, sc):
        m = self.m
        m.memory.reset()
        heap = record.Heap(m)
        scratch = heap.take(0x40, 0x3E)
        sets = []
        for form, members in ((sc["vform"], sc["validators"]), (sc["sform"], sc["signers"])):
            form = {"tree": "tree", "tree1": "tree1"}.get(form, form)
            self.header(heap, scratch, form, [(MEMBERS[i], b"") for i in sorted(members)], weight.SET, 0x14)
            sets.append(m.memory.bytes_at(scratch, 0x20))
        rec = sets[0] + sets[1]
        self.header(heap, scratch, sc["records"], [(b"", rec)], RECORDS, RECORDS["vstride"])
        rnd = m.memory.bytes_at(scratch, 0x20) + bytes([1]) + bytes([0x3E]) * 7       # pending byte +0x20
        v = bytearray([0x3E]) * 0x80
        m.memory.put_bytes(VALUE, bytes(v))
        self.header(heap, VALUE + 0x18, sc["rounds"], [(b"", rnd)], ROUNDS, ROUNDS["vstride"])


HEADER = "scenario\tsource\trounds\trecords\tvalidator_set\tsigner_set\tvalidators\tsigners\tquery\tresult"


def table(image, patches=None):
    q = Query(image, patches)
    lines = [HEADER]
    for sc in SYNTHETIC:
        names = sc["queries"] or sorted({"a%d" % i for i in sc["validators"] + sc["signers"]},
                                        key=lambda n: int(n[1:])) + ["x", "y", "z", "w"]
        pairs = query_pairs(names) + crossed(sc["validators"], sc["signers"])
        head = [sc["name"], "synthetic", sc["rounds"], sc["records"], sc["vform"], sc["sform"],
                listing(sc["validators"]), listing(sc["signers"])]
        for pair in pairs:
            try:
                q.build(sc)
                got = q.ask(*pair)
            except Halt as e:
                got = "halt:%s" % e
            lines.append("\t".join(head + [show(*pair), got]))
    by_name = {sc["name"]: sc for sc in quorum.SCENARIOS}
    for name in BUILT:
        sc = by_name[name]
        try:
            q.run.scenario(sc)
            st = quorum.state(q.m)
        except Halt as e:
            lines.append("\t".join([name, "built", "-", "-", "-", "-", "-", "-", "-", "halt:%s" % e]))
            continue
        validators = signers = "-"
        if st != "none":
            parts = dict(p.split("=", 1) for p in st.split(";"))
            validators, signers = parts["validators"], parts["signers"]
        people = sorted(set(sc["weights"]) | set(sc["vset"]))
        names = ["a%d" % i for i in people] + ["x", "y", "z"]
        pairs = [p for n in names for p in [(1, n, 1, n), (1, n, 0, n), (0, n, 1, n)]]
        forms = ["-", "-"]
        if st != "none":
            rnd = record.read_map(q.m, VALUE + 0x18, None, quorum.ROUND, 0)[0][0]
            rec = record.read_map(q.m, rnd, None, quorum.RECORD, 0)[0][0]
            forms = ["tree" if q.m.memory.read(rec + o, 8) == MIN else "rows" for o in (0, 0x20)]
        head = [name, "built", "rows", "rows", forms[0], forms[1], validators, signers]
        for pair in pairs:
            try:
                got = q.ask(*pair)
            except Halt as e:
                got = "halt:%s" % e
            lines.append("\t".join(head + [show(*pair), got]))
    return "\n".join(lines) + "\n"


WITNESS = {
    0x3691811: "41894725",               # mov %eax,0x25(%r15)                   voter tail in slot 2
    0x3691819: "410f114715",             # movups %xmm0,0x15(%r15)              voter in slot 2
    0x369181E: "c684248002000001",       # movb $0x1,0x280(%rsp)                 slot 1 Some
    0x3691826: "c684249502000001",       # movb $0x1,0x295(%rsp)                 slot 2 Some
    0x3691834: "e847d58700",             # call 0x3f0ed80
    0x3F0ED94: "0fb66e15",               # movzbl 0x15(%rsi),%ebp               slot 2 tag
    0x3F0ED98: "803e01",                 # cmpb $0x1,(%rsi)                      slot 1 Some?
    0x3F0EDB3: "488b4318",               # mov 0x18(%rbx),%rax                   round map at value +0x18
    0x3F0EF67: "48390f",                 # cmp %rcx,(%rdi)                       record +0: validators set form
    0x3F0EFF6: "0f84ca020000",           # je 0x3f0f2c6                          found in the B-tree: true
    0x3F0F02F: "e8dc686400",             # call 0x4555910                        compact validators search
    0x3F0F037: "0f8489020000",           # je 0x3f0f2c6                          Ok(_): true
    0x3F0F03D: "4080fd01",               # cmp $0x1,%bpl                         slot 2 Some?
    0x3F0F047: "4983c616",               # add $0x16,%r14                        slot 2 address
    0x3F0F207: "48394f20",               # cmp %rcx,0x20(%rdi)                   record +0x20: signers set form
    0x3F0F2CA: "4883c720",               # add $0x20,%rdi                        compact signers search
    0x3F0F2DB: "0f94c0",                 # sete %al                              Ok(_): true
    0x3F0F2B5: "31c0",                   # xor %eax,%eax                         otherwise false
}
CONTROLS = (
    ("slot1_tag_inverted", {0x3F0ED9A: (0x01, 0x00)}),
    ("slot2_tag_inverted", {0x3F0F040: (0x01, 0x00)}),
    ("slot2_reads_slot1", {0x3F0F04A: (0x16, 0x01)}),
    ("signers_read_validators", {0x3F0F2CD: (0x20, 0x00)}),
    ("tree_validator_hit_ignored", {0x3F0EFF7: (0x84, 0x85)}),
    ("compact_validator_hit_inverted", {0x3F0F038: (0x84, 0x85)}),
    ("compact_signer_hit_inverted", {0x3F0F2DC: (0x94, 0x95)}),
    ("round_map_offset", {0x3F0EDB6: (0x18, 0x10)}),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    blob = image.blob
    print("target", SHA256)
    for va, size in SIZES.items():
        s, e = image.exact_fde(va)
        if (s, e - s) != (va, size):
            raise SystemExit("FDE of %#x" % va)
        print("exact FDE %#x..%#x (%d B)" % (s, e, e - s))
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x: %s" % (va, blob[off:off + len(want)].hex()))
    print("witness instructions:", len(WITNESS))
    text = table(image)
    if "halt:" in text or "byte:" in text:
        raise SystemExit("a scenario halted:\n" + "\n".join(l for l in text.splitlines() if "halt:" in l or
                                                            "byte:" in l))
    for name, patch in CONTROLS:
        for va, (old, _new) in patch.items():
            if blob[image.offset(va)] != old:
                raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[image.offset(va)]))
        mutated = table(image, {va: new for va, (_old, new) in patch.items()})
        a, b = text.splitlines(), mutated.splitlines()
        changed = sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b))
        if not changed:
            raise SystemExit("control %s changes no row" % name)
        print("control %-32s %s changes %d rows" % (
            name, " ".join("%#x:%#04x->%#04x" % (va, o, n) for va, (o, n) in patch.items()), changed))
    body = [r.split("\t") for r in text.splitlines()[1:]]
    print("rows: %d (synthetic %d, built %d; true %d, false %d)" % (
        len(body), sum(r[1] == "synthetic" for r in body), sum(r[1] == "built" for r in body),
        sum(r[9] == "true" for r in body), sum(r[9] == "false" for r in body)))
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    else:
        print("cases.tsv matches")


if __name__ == "__main__":
    main()
