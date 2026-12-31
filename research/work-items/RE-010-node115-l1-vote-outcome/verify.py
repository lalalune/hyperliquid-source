#!/usr/bin/env python3
"""RE-010 #3924: node #115 applies a decided validator L1 vote on an outcome deployment (`O`, 0x2c59960).

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
See README.md for the claims. Each line of cases.jsonl is one exchange state and a list of votes, which run one after
the other through the vote apply step 0x2913750 (timed copy 0x50d3f40, recording copy 0x50d3530) from entry to return.
Every callee is interpreted. Stubbed: the three functions that register an outcome or a question with its tokens
(recorded), the allocator and the libc memory functions.

Without --write the derived tables must equal the committed files byte for byte. Standard library only.

    python3 research/work-items/RE-010-node115-l1-vote-outcome/verify.py [--write] [--no-mutants]
"""

import argparse
import hashlib
import importlib.util
import json
import multiprocessing
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (HEAP_BASE, MASK, R8, RAX, RCX, RDI, RDX, RSI, SHA256, EvidenceError, Halt, Insn, Machine,  # noqa: E402
                     decode_range, load_image)

RECORD = ROOT / "research/work-items/RE-010-node115-vote-tracker-record/verify.py"
RECORD_SHA256 = "0bbea11ca028ecef4362874877c49b606a34dd45c9e7b058d493a27c21b4f19a"
CASES, ORDER, MUTANTS = HERE / "cases.jsonl", HERE / "order.jsonl", HERE / "mutants.tsv"
MIN, OK = 1 << 63, 0x1A2

# copy, vote apply, outcome arm, registration of an outcome, a question with its outcomes, an outcome of a question
COPIES = (("central", 0x2913750, 0x2C59960, 0x2C60F60, 0x2C5FA80, 0x2C607E0),
          ("timed", 0x50D3F40, 0x55CFE90, None, None, None),
          ("recording", 0x50D3530, 0x55D1FF0, None, None, None))
ARM_SIZE = 8544
# Offsets in the arm of the calls to the three registrations.
REGISTRATIONS = {"outcome": (0x2C59CC6, 0x2C5A43D), "question": (0x2C5B334, 0x2C5B41A), "named": (0x2C5A555, 0x2C5B1D3)}
MEMCPY, BCMP, MEMCMP, MEMMOVE, MEMSET = 0x64DF508, 0x64DF9F8, 0x64DFB50, 0x64DF568, 0x64DF750
ALLOC, ALLOC_ERROR, FREE, REALLOC = 0x6355830, 0x141E264, 0x635DE30, 0x635A7A0
HASH = 0x47172C0
OUT, VOTE, STATE, AREA = (HEAP_BASE + o for o in (0x100, 0x200, 0x1000, 0x10000))
OUTCOMES, QUESTIONS, TEMPLATES, VENUES, PAUSED = 0x168, 0x1B0, 0x1F8, 0x218, 0x2A8
OUTCOME_ROW, QUESTION_ROW, TEMPLATE_ROW, VENUE_ROW = 0xA0, 0x78, 0x98, 0x68
# B-tree nodes: text -> hint byte, and template id -> template.
HINTS = dict(keys=0x8, kstride=0x18, vals=0x114, vstride=0x1, len=0x112, edges=0x120, parent=0x0, pidx=0x110, leaf=0x120,
             internal=0x180)
TREE = dict(keys=0x588, kstride=0x18, vals=0x0, vstride=0x80, len=0x692, edges=0x698, parent=0x580, pidx=0x690, leaf=0x698,
            internal=0x6F8)
FORMS = ("rows", "rows_wrapped", "tree1", "tree")


def load_record():
    data = RECORD.read_bytes()
    if hashlib.sha256(data).hexdigest() != RECORD_SHA256:
        raise SystemExit("vote-tracker-record harness changed")
    spec = importlib.util.spec_from_file_location("vote_tracker_record", RECORD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load_record()


# ---- scenarios -------------------------------------------------------------------------------------------------------
def template(id, role="question", name="", description="", hints=()):
    """role: "question", {"side": [a, b]} or {"parent": id}. A hint is a number 0..=6 in the order of the wire names."""
    return dict(id=id, role=role, name=name, description=description, hints=[list(h) for h in hints])


def side(a="Yes", b="No"):
    return {"side": [a, b]}


def parent(id):
    return {"parent": id}


def register(*args, **kw):
    return {"template": template(*args, **kw)}


def group(question, *named):
    return {"group": [question, list(named)]}


SCENARIOS = []


def scenario(name, *votes, templates=(), form="rows", outcomes=(), questions=(), paused=0, extra=0, vote_form="rows",
             registered=OK, limit=None):
    SCENARIOS.append(dict(name=name, votes=list(votes), templates=list(templates), form=form, outcomes=list(outcomes),
                          questions=list(questions), paused=paused, extra=extra, vote_form=vote_form,
                          registered=registered))


D = "description"
# Descriptions of outcomes and questions.
ROWS = ((7, "seven"), (1 << 63, ""), (2, "two"), (9, "nine"), (300, "a" * 40))
for kind in ("outcome", "question"):
    key = kind + "s"
    for count in (0, 1, 2, 5):
        rows = ROWS[:count]
        for id in (7, 2, 9, 1 << 63, 0):
            scenario("%s_%d_rows_id_%d" % (kind, count, id), {kind: [id, "new text"]}, **{key: rows})
    for size in (0, 1, 2999, 3000, 3001):
        scenario("%s_text_%d" % (kind, size), {kind: [7, "t" * size]}, **{key: ROWS})
    scenario("%s_long_and_unknown" % kind, {kind: [8, "t" * 3001]}, **{key: ROWS})
    scenario("%s_prefix" % kind, {kind: [7, "template:x"]}, **{key: ROWS})
    scenario("%s_twice" % kind, {kind: [7, "one"]}, {kind: [2, ""]}, {kind: [7, "three"]}, **{key: ROWS})
    scenario("%s_only_in_the_other_map" % kind, {kind: [7, "x"]},
             **{("questions" if kind == "outcome" else "outcomes"): ROWS})
    scenario("%s_paused" % kind, {kind: [7, "x"]}, paused=1, **{key: ROWS})
    scenario("%s_paused_2" % kind, {kind: [7, "x"]}, paused=2, **{key: ROWS})

# One template: id, texts, role.
for size in (0, 1, 9, 90, 91, 92, 100, 101):
    scenario("id_%d" % size, register("i" * size))
for size in (0, 99, 100, 101):
    scenario("name_%d" % size, register("t", name="n" * size))
for size in (0, 2999, 3000, 3001):
    scenario("description_%d" % size, register("t", description="d" * size))
scenario("name_and_description", register("t", name="n" * 101, description="d" * 3001))
for a in (0, 1, 91, 92, 100, 101):
    for b in (0, 1, 91, 92, 100, 101):
        scenario("side_%d_%d" % (a, b), register("t", side("a" * a, "b" * b)))
scenario("side_before_name", register("t", side("a" * 101), name="n" * 101))
scenario("side_after_name", register("t", side(""), name="n" * 101))
scenario("id_before_side", register("", side("a" * 101)))
Q0, S0, N0 = template("q"), template("s", side()), template("n", parent("q"))
for form in FORMS:
    for id in ("q", "s", "n", "x", ""):
        scenario("parent_%s_%s" % (id or "empty", form), register("t", parent(id)), templates=(N0, Q0, S0), form=form)
    for id in ("q", "s", "n", "m", "r", "a", "z"):
        scenario("exists_%s_%s" % (id, form), register(id, side()), templates=(N0, Q0, S0), form=form)
for size in (90, 91, 92, 101):
    scenario("parent_length_%d" % size, register("t", parent("i" * size)), templates=(template("i" * min(size, 91)),))
scenario("parent_is_itself", register("t", parent("t")))
scenario("parent_without_templates", register("t", parent("q")))
scenario("exists_before_parent", register("n", parent("x")), templates=(N0, Q0, S0))
scenario("exists_before_side", register("n", side("")), templates=(N0, Q0, S0))
scenario("parent_before_keywords", register("t", parent("x"), hints=(("k", 0),)), templates=(Q0,))
scenario("side_before_keywords", register("t", side(""), hints=(("k", 0),)))
scenario("exists_before_keywords", register("q", hints=(("k", 0),)), templates=(Q0,))
# Two templates that depend on each other, in both orders.
scenario("question_then_outcome", register("a"), register("b", parent("a")), register("a", side()), register("b"))
scenario("outcome_then_question", register("b", parent("a")), register("a"), register("b", parent("a")))
scenario("paused_template", register("t"), paused=1)

# Keywords.
for hint in range(7):
    scenario("hint_%d" % hint, register("t", name="{k}", hints=(("k", hint),)))
for text, label in (("", "empty"), ("k" * 30, "30"), ("k" * 31, "31"), ("a{b", "open"), ("a}b", "close"), ("a|b", "bar"),
                    ("a:b", "colon"), ("a~b", "tilde"), ("a;b", "semicolon"), ("a9b", "digit"), ("a z", "space"),
                    ("\u00e9", "two_bytes"), ("\u20ac", "three_bytes"), ("\U0001f600", "four_bytes"),
                    ("\u017b", "low_byte_7b"), ("\u013a", "low_byte_3a"), ("\u00e9:", "two_bytes_colon"),
                    ("\u20ac{", "three_bytes_open"), ("\U0001f600|", "four_bytes_bar"), ("a\0b", "nul")):
    scenario("keyword_%s" % label, register("t", name="{%s}" % text, hints=((text, 1),)))
scenario("keyword_long_before_bad", register("t", hints=(("a" * 31, 1), ("b:", 1))))
scenario("keyword_bad_before_long", register("t", hints=(("a:", 1), ("b" * 31, 1))))
for label, kw in (("name", dict(name="x {k} y")), ("description", dict(description="x {k}")), ("nowhere", dict(name="k")),
                  ("open", dict(name="{k")), ("close", dict(name="k}")), ("inner", dict(name="{ k}")),
                  ("other", dict(name="{kk}")), ("twice", dict(name="{k}{k}")), ("nested", dict(name="{{k}}")),
                  ("split", dict(name="{", description="k}"))):
    for role, r in (("question", "question"), ("side", side()), ("parent", parent("q"))):
        scenario("used_%s_%s" % (label, role), register("t", r, hints=(("k", 2),), **kw), templates=(Q0,))
scenario("used_first_side", register("t", side("a{k}", "b"), hints=(("k", 2),)))
scenario("used_second_side", register("t", side("a", "{k}b"), hints=(("k", 2),)))
scenario("used_in_parent_id", register("t", parent("{k}"), hints=(("k", 2),)), templates=(template("{k}"),))
scenario("used_in_own_id", register("{k}", hints=(("k", 2),)))
KEYS = tuple("k%02d" % i for i in range(40))
ALL = "".join("{%s}" % k for k in KEYS)
for form in FORMS:
    for count in (2, 5, 40):
        hints = tuple((k, i % 7) for i, k in enumerate(KEYS[:count]))
        scenario("keywords_%d_%s" % (count, form), register("t", description=ALL, hints=hints), vote_form=form)
        for miss in (0, count - 1):
            text = ALL.replace("{%s}" % KEYS[miss], "")
            scenario("keywords_%d_%s_without_%d" % (count, form, miss), register("t", description=text, hints=hints),
                     vote_form=form)
MANY = tuple("%03d" % i for i in range(101))
for count in (99, 100, 101):
    scenario("keywords_%d" % count, register("t", description="".join("{%s}" % k for k in MANY),
                                             hints=tuple((k, 0) for k in MANY[:count])))
    scenario("keywords_%d_tree" % count, register("t", description="".join("{%s}" % k for k in MANY),
                                                  hints=tuple((k, 0) for k in MANY[:count])), vote_form="tree")
# Maps of more than 64 keywords stay trees up to the checks.
for form in ("rows", "tree"):
    for at in (0, 50, 99):
        for label, bad in (("unused", "zz%d" % at), ("colon", "%03d:" % at), ("long", "%03d" % at + "x" * 28)):
            keys = [bad if i == at else k for i, k in enumerate(MANY[:100])]
            texts = "".join("{%s}" % k for k in keys if k != bad or label != "unused")
            scenario("keywords_100_%s_%s_%d" % (form, label, at), register("t", description=texts, hints=tuple((k, 0) for k in keys)),
                     vote_form=form)
scenario("keywords_101_all_bad", register("t", hints=tuple((k + ":", 0) for k in MANY)))
scenario("name_before_keywords", register("t", name="n" * 101, hints=tuple((k, 0) for k in MANY)))

# A question with its named outcomes.
A, B, C = (template(x, parent("g"), name="named " + x) for x in "abc")
G = template("g", name="question")
scenario("group", group(G, A, B, C))
scenario("group_one", group(G, A))
scenario("group_none", group(G))
scenario("group_none_bad_question", group(template("")))
for count in (9, 10, 11):
    scenario("group_%d" % count, group(G, *(template("n%02d" % i, parent("g")) for i in range(count))))
scenario("group_11_bad_question", group(template(""), *(template("n%02d" % i, parent("g")) for i in range(11))))
scenario("group_side_question", group(template("g", side()), A))
scenario("group_parent_question", group(template("g", parent("q")), A), templates=(Q0,))
scenario("group_parent_other", group(G, A, template("b", parent("q"))), templates=(Q0,))
scenario("group_parent_prefix", group(G, template("b", parent("gg"))))
scenario("group_named_side", group(G, A, template("b", side())))
scenario("group_named_question", group(G, template("b"), A))
scenario("group_same_named", group(G, A, B, A))
scenario("group_named_as_question", group(G, template("g", parent("g"))))
for x in "gabc":
    scenario("group_exists_%s" % x, group(G, A, B, C), templates=(template(x, side()), Q0))
    scenario("group_exists_%s_tree" % x, group(G, A, B, C), templates=(template(x, side()), Q0), form="tree1")
scenario("group_reversed", group(G, C, B, A))
scenario("group_bad_question_then_named", group(template("g" * 92), template("", parent("g"))))
scenario("group_bad_named", group(G, A, template("", parent("g")), template("b", parent("g"), name="n" * 101)))
scenario("group_bad_named_order", group(G, A, template("b", parent("g"), name="n" * 101), template("", parent("g"))))
scenario("group_bad_named_before_side_question", group(template("g", side()), template("", parent("g"))))
scenario("group_side_question_empty_side", group(template("g", side("")), A))
K = (("k", 0),)
scenario("group_keyword_question", group(template("g", name="{k}", hints=K), A))
scenario("group_keyword_question_unused", group(template("g", hints=K), A))
scenario("group_keyword_question_in_named", group(template("g", hints=K), template("a", parent("g"), name="{k}")))
scenario("group_keyword_named", group(G, A, template("b", parent("g"), description="{k}", hints=K)))
scenario("group_keyword_named_unused", group(G, A, template("b", parent("g"), hints=K), C))
scenario("group_keyword_after_exists", group(template("g", hints=K), A), templates=(template("a"),))
scenario("group_parent_after_exists", group(G, template("b", parent("q"))), templates=(template("b"),))
scenario("group_then_outcome", group(G, A), register("z", parent("g")), register("y", parent("a")), group(G, B))
scenario("group_then_group", group(G, A, B), group(template("h"), template("c", parent("h"))))
scenario("group_paused", group(G, A), paused=1)

# How many templates there may be. `extra` adds to the stored length of a B-tree map, which only the limit reads.
SOME = tuple(template("t%02d" % i) for i in range(20))
for count in (9998, 9999, 10000):
    scenario("limit_%d" % count, register("x"), templates=SOME, form="tree", extra=count - 20)
    scenario("limit_%d_exists" % count, register("t05"), templates=SOME, form="tree", extra=count - 20)
    scenario("limit_%d_group" % count, group(G, A), templates=SOME, form="tree", extra=count - 20)
    scenario("limit_%d_unused" % count, register("x", hints=K), templates=SOME, form="tree", extra=count - 20)
    scenario("limit_%d_side" % count, register("x", side("")), templates=SOME, form="tree", extra=count - 20)
    scenario("limit_%d_group_exists" % count, group(G, template("t05", parent("g"))), templates=SOME, form="tree",
             extra=count - 20)
scenario("limit_9989_group_11", group(G, *(template("n%02d" % i, parent("g")) for i in range(10))), templates=SOME,
         form="tree", extra=9989 - 20)
scenario("limit_9990_group_11", group(G, *(template("n%02d" % i, parent("g")) for i in range(10))), templates=SOME,
         form="tree", extra=9990 - 20)
# The store changes from rows to a tree on the way.
scenario("grow", *(register("%03d" % (i * 37 % 101)) for i in range(70)), register("005"), register("x", parent("005")))
scenario("grow_groups", *(group(template("%02d" % i), *(template("%02d%s" % (i, x), parent("%02d" % i)) for x in "zab"))
                          for i in range(20)), group(template("new"), template("03a", parent("new"))))

# Sub-deployers of the zero user.
Z, U, V = "00" * 20, "11" * 20, "22" * 20
for count in (0, 1, 100, 101):
    scenario("sub_deployers_%d" % count, {"sub": [[1, i % 5, "%040x" % i] for i in range(count)]})
scenario("sub_deployers_paused", {"sub": []}, paused=1)

# Registrations: only the checks before the registration run.
P = "template:"
for size in (0, 1, 8, 9, 99, 100, 101):
    for label, text in (("x", "x" * size), ("prefix", (P + "x" * size)[:size])):
        name = "%s_%d" % (label, size)
        scenario("register_outcome_%s" % name, {"standalone": [3, text, D, "Yes", "No"]})
        scenario("register_named_%s" % name, {"associate": [71, 3, text, D, "Yes", "No"]})
        scenario("register_question_%s" % name, {"question_tokens": [3, text, D, "fallback", D, [["a", D]]]})
        scenario("register_fallback_%s" % name, {"question_tokens": [3, "question", D, text, D, [["a", D]]]})
        scenario("register_child_%s" % name, {"question_tokens": [3, "question", D, "f", D, [["a", D], [text, D]]]})
for text in ("Template:x", "xtemplate:", "template;", " template:"):
    scenario("register_not_prefix_%s" % text, {"standalone": [3, text, D, "Yes", "No"]},
             {"question_tokens": [3, text, D, text, D, [[text, D]]]}, {"associate": [71, 3, text, D, "a", "b"]})
for count in (0, 100, 101):
    scenario("register_children_%d" % count, {"question_tokens": [3, "q", D, "f", D, [["n", D]] * count]})
scenario("register_children_101_bad_fallback", {"question_tokens": [3, "q", D, P, D, [["n", D]] * 101]})
scenario("register_long_child_after_prefix", {"question_tokens": [3, "q", D, "f", D, [[P, D], ["n" * 101, D]]]})
scenario("register_long_text", {"standalone": [3, "n", "d" * 3001, "y" * 101, ""]})
scenario("register_refused", {"standalone": [3, "n", D, "Yes", "No"]}, {"question_tokens": [3, "q", D, "f", D, []]},
         {"associate": [71, 3, "n", D, "Yes", "No"]}, registered=0x2C)
scenario("register_paused", {"standalone": [3, "n", D, "Yes", "No"]}, paused=1)


# The loop at 0x448da50 fills an array of template pointers with four instructions that tools/x86_115.py does not have.
PACKED = {0x448DA54: ("660ff4e9", "pmuludq", 5, 1), 0x448DA58: ("660fd4ea", "paddq", 5, 2),
          0x448DA60: ("660f73d620", "psrlq", 6, None), 0x448DA65: ("660ff4f1", "pmuludq", 6, 1),
          0x448DA69: ("660f73f620", "psllq", 6, None), 0x448DA6E: ("660fd4f5", "paddq", 6, 5),
          0x448DA79: ("660fd4f3", "paddq", 6, 3), 0x448DA88: ("660fd4c4", "paddq", 0, 4)}


class PackedMachine(Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for va, (code, op, a, b) in PACKED.items():
            code = bytes.fromhex(code)
            if bytes(image.blob[image.offset(va):image.offset(va) + len(code)]) != code:
                raise SystemExit("bytes at %#x" % va)
            self.cache[va] = Insn(va, len(code), "packed " + op, ("x", a), None if b is None else ("x", b), 16)

    def step(self, row):
        if not row.op.startswith("packed "):
            return super().step(row)
        op, a = row.op[7:], self.xmm[row.a[1]]
        b = self.xmm[row.b[1]] if row.b else 0
        out = 0
        for at in (0, 64):
            x, y = a >> at & MASK[8], b >> at & MASK[8]
            lane = {"pmuludq": (x & MASK[4]) * (y & MASK[4]), "paddq": x + y, "psrlq": x >> 32, "psllq": x << 32}[op]
            out |= (lane & MASK[8]) << at
        self.xmm[row.a[1]] = out
        return row.next


# ---- machine ---------------------------------------------------------------------------------------------------------
def limit(size):
    """A mutant may ask for any number of bytes."""
    if size > 1 << 20:
        raise Halt("%d bytes" % size)
    return size


class Heap(T.Heap):
    """Allocations of the harness are known to the free hook with their size."""

    def __init__(self, m):
        super().__init__(m)
        self.live = {}

    def take(self, size, fill=0x5A):
        limit(size)
        at = super().take(size, fill)
        self.live[at] = size
        return at


class Callees:
    """Every direct call must be an exact FDE start; the reached ones are listed."""

    def __init__(self, image, stubs):
        self.image, self.stubs, self.reached = image, stubs, set()

    def __contains__(self, target):
        if target in self.stubs or target not in self.image.fde_ends:
            return False
        self.reached.add(target)
        return True


def text(heap, data):
    data = data.encode() if isinstance(data, str) else data
    ptr = 1
    if data:
        ptr = heap.take(len(data))
        heap.m.memory.put_bytes(ptr, data)
    return b"".join(x.to_bytes(8, "little") for x in (len(data), ptr, len(data)))


def map_bytes(heap, form, items, layout, row):
    """The 0x20 bytes of an ordered map."""
    if not items and form.startswith("rows"):
        return b"".join(x.to_bytes(8, "little") for x in (0, 8, 0, 0))
    head = STATE - 0x40
    T.put_map(heap, head, form, items, layout, row)
    return heap.m.memory.bytes_at(head, 0x20)


def template_bytes(heap, t, form):
    pad = 1 if form.startswith("tree") else 8
    hints = [(text(heap, k), bytes([v]) + b"\x77" * (pad - 1)) for k, v in sorted(t["hints"], key=lambda h: h[0].encode())]
    role = t["role"]
    if role == "question":
        tail = MIN.to_bytes(8, "little") + b"\x66" * 0x28
    elif "side" in role:
        tail = text(heap, role["side"][0]) + text(heap, role["side"][1])
    else:
        tail = (MIN + 1).to_bytes(8, "little") + text(heap, role["parent"]) + b"\x66" * 0x10
    out = text(heap, t["id"]) + text(heap, t["name"]) + text(heap, t["description"]) + \
        map_bytes(heap, form, hints, HINTS, 0x20) + tail
    if len(out) != TEMPLATE_ROW:
        raise Halt("template size")
    return out


def vec(heap, rows, stride):
    data = b"".join(rows)
    ptr = heap.take(len(data)) if data else 8 if stride != 0x16 else 1
    if data:
        heap.m.memory.put_bytes(ptr, data)
    return b"".join(x.to_bytes(8, "little") for x in (len(rows), ptr, len(rows)))


def vote_bytes(heap, vote, form):
    u64 = lambda x: x.to_bytes(8, "little")  # noqa: E731
    (kind, v), = vote.items()
    if kind == "standalone":
        body = u64(MIN) + b"".join(text(heap, x) for x in v[1:]) + u64(v[0])
    elif kind == "question_tokens":
        rows = [text(heap, a) + text(heap, b) for a, b in v[5]]
        body = u64(MIN + 1) + b"".join(text(heap, x) for x in v[1:5]) + vec(heap, rows, 0x30) + u64(v[0])
    elif kind == "outcome":
        body = u64(MIN + 4) + text(heap, v[1]) + u64(v[0])
    elif kind == "associate":
        body = u64(MIN + 5) + b"".join(text(heap, x) for x in v[2:]) + u64(v[1]) + u64(v[0])
    elif kind == "question":
        body = u64(MIN + 6) + text(heap, v[1]) + u64(v[0])
    elif kind == "template":
        body = u64(MIN + 7) + template_bytes(heap, v, form)
    elif kind == "group":
        question = template_bytes(heap, v[0], form)
        if question[:8] == bytes(8):
            question = question[:8] + u64(1) + question[16:]
        body = question + vec(heap, [template_bytes(heap, t, form) for t in v[1]], TEMPLATE_ROW)
    elif kind == "sub":
        body = u64(MIN + 12) + vec(heap, [bytes([a, p]) + bytes.fromhex(u) for a, p, u in v], 0x16)
    if len(body) > 0xB0:
        raise Halt("vote size")
    return body + b"\xC5" * (0xB0 - len(body))


def index_map(m, heap, at, rows, stride, key_at):
    """An IndexMap of u64 keys at `at`, with the hashes of 0x47172c0."""
    w = m.memory.write
    data = heap.take(max(1, len(rows)) * stride)
    ctrl = heap.take(8 * 16 + 32, 0xFF) + 8 * 16
    keys = (0x0123456789ABCDEF, 0xFEDCBA9876543210)
    for i, (key, row) in enumerate(rows):
        m.memory.put_bytes(data + stride * i, row)
        w(data + stride * i + key_at, 8, key)
        hashed = m.run(HASH, {RDI: keys[0], RSI: keys[1], RDX: key})
        slot = next(s for s in ((hashed + j) & 15 for j in range(16)) if m.memory.read(ctrl + s, 1) == 0xFF)
        w(ctrl + slot, 1, hashed >> 57)
        w(ctrl + 16 + slot, 1, hashed >> 57)
        w(ctrl - 8 * (slot + 1), 8, i)
    for i, value in enumerate((max(1, len(rows)), data, len(rows), ctrl, 15, 14 - len(rows), len(rows)) + keys):
        w(at + 8 * i, 8, value)
    return data


def read_text(m, at, found):
    cap, ptr, size = (m.memory.read(at + o, 8) for o in (0, 8, 0x10))
    if cap:
        found[ptr] = cap
    return m.memory.bytes_at(ptr, limit(size)).decode() if size else ""


def read_nodes(m, at, layout, found):
    """The nodes of a B-tree map."""
    r = m.memory.read

    def walk(n, h):
        found[n] = layout["internal"] if h else layout["leaf"]
        if h:
            for i in range(r(n + layout["len"], 2) + 1):
                walk(r(n + layout["edges"] + 8 * i, 8), h - 1)
    if r(at + 8, 8):
        walk(r(at + 8, 8), r(at + 0x10, 8))


def read_rows(m, at, layout, row, found, extra=0):
    limit(m.memory.read(at + 0x18, 8))
    if m.memory.read(at, 8) == MIN:
        read_nodes(m, at, layout, found)
        size = m.memory.read(at + 0x18, 8)
        m.memory.write(at + 0x18, 8, size - extra)
        rows = T.read_map(m, at, layout, row, 0x18)
        m.memory.write(at + 0x18, 8, size)
        return rows
    if m.memory.read(at, 8):
        found[m.memory.read(at + 8, 8)] = m.memory.read(at, 8) * row
    return T.read_map(m, at, layout, row, 0x18)


def read_templates(m, found, extra):
    r = m.memory.read
    out = []
    for key, value in read_rows(m, STATE + TEMPLATES, TREE, TEMPLATE_ROW, found, extra):
        hints = [[read_text(m, k, found), r(v, 1)] for k, v in read_rows(m, value + 0x30, HINTS, 0x20, found)]
        word = r(value + 0x50, 8)
        if word == MIN:
            role = "question"
        elif word == MIN + 1:
            role = parent(read_text(m, value + 0x58, found))
        else:
            role = side(read_text(m, value + 0x50, found), read_text(m, value + 0x68, found))
        out.append(template(read_text(m, key, found), role, read_text(m, value, found), read_text(m, value + 0x18, found),
                            hints))
    return out


def machine(image, stubs, patches=None):
    m = PackedMachine(image, patches)
    m.memory.reset()
    m.step_limit = 3_000_000
    mem = m.memory
    heap = Heap(m)

    def alloc(mm):
        mm.regs[RAX] = heap.take(mm.regs[RDI], 0x4D)

    def free(mm):
        at, size = mm.regs[RDI], mm.regs[RSI]
        if heap.live.pop(at, None) != size:
            raise Halt("free of %#x with size %d" % (at, size))

    def realloc(mm):
        old, size = mm.regs[RDI], mm.regs[RSI]
        count = heap.live.pop(old)
        at = heap.take(size, 0x4D)
        mem.copy(at, old, min(count, size))
        mm.regs[RAX] = at

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], limit(mm.regs[RDX]))
        mm.regs[RAX] = mm.regs[RDI]

    def memcmp(mm):
        n = limit(mm.regs[RDX])
        a, b = (mem.bytes_at(mm.regs[reg], n) if n else b"" for reg in (RDI, RSI))
        mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    def memset(mm):
        mem.put_bytes(mm.regs[RDI], bytes([mm.regs[RSI] & 0xFF]) * limit(mm.regs[RDX]))
        mm.regs[RAX] = mm.regs[RDI]

    imports = {slot: 0x7700000000 + slot for slot in (MEMCPY, BCMP, MEMCMP, MEMMOVE, MEMSET)}
    mem.statics.update(image.relative())
    mem.statics.update(imports)
    m.slots = {ALLOC: alloc, FREE: free, REALLOC: realloc, imports[MEMCPY]: memcpy, imports[MEMMOVE]: memcpy,
               imports[BCMP]: memcmp, imports[MEMCMP]: memcmp, imports[MEMSET]: memset}
    m.real = Callees(image, set(m.slots) | {ALLOC_ERROR} | stubs)
    return m, heap


def reply(m):
    r = m.memory.read
    word = r(OUT, 2)
    if word == OK:
        return "ok"
    if word == 0x191:
        return m.memory.bytes_at(r(OUT + 8, 8), limit(r(OUT + 0x10, 8))).decode()
    if word in (0xFC, 0xFD):
        return [word, r(OUT + 8, 8)]
    if word == 0x193:
        return [word, r(OUT + 2, 1)]
    return [word]


def run(image, copy, sc, patches=None, seen=None, reached=None):
    label, apply, arm, *registrations = copy
    m, heap = machine(image, set(registrations), patches)
    mem, w, r = m.memory, m.memory.write, m.memory.read
    calls = []

    def registration(name, question):
        def hook(mm):
            regs = mm.regs
            args = regs[R8] if question else regs[RCX]
            if regs[RSI] != STATE or mem.bytes_at(regs[RDX], 20) != bytes(20):
                raise Halt("registration arguments")
            if not question and mm.xmm[0] & (1 << 64) - 1:
                raise Halt("fee scale")
            calls.append([name] + ([regs[RCX]] if question else []) + [args - vote_copy(mm, args)])
            w(regs[RDI], 2, sc["registered"])
        return hook

    def vote_copy(mm, args):
        # The arm works on a copy of the vote; the arguments are at +8 of it.
        return args - 8 if mem.bytes_at(args - 8, 0xA8) == mem.bytes_at(VOTE, 0xA8) else 0

    names = ("outcome", False), ("question", False), ("named", True)
    m.calls = {at: registration(*name) for at, name in zip(registrations, names)}

    mem.put_bytes(STATE, bytes(0x5900))
    outcome_rows = [(id, b"\x21" * 0x40 + text(heap, "name") + text(heap, d) + b"\x22" * 0x30) for id, d in sc["outcomes"]]
    question_rows = [(id, text(heap, "name") + text(heap, d) + b"\x23" * 0x48) for id, d in sc["questions"]]
    outcomes = index_map(m, heap, STATE + OUTCOMES, outcome_rows, OUTCOME_ROW, 0x98)
    questions = index_map(m, heap, STATE + QUESTIONS, question_rows, QUESTION_ROW, 0x70)
    stored = sorted(sc["templates"], key=lambda t: t["id"].encode())
    items = [(b[:0x18], b[0x18:]) for b in (template_bytes(heap, t, "rows") for t in stored)]
    mem.put_bytes(STATE + TEMPLATES, map_bytes(heap, sc["form"], items, TREE, TEMPLATE_ROW))
    w(STATE + TEMPLATES + 0x18, 8, len(items) + sc["extra"])
    mem.put_bytes(STATE + VENUES, map_bytes(heap, "rows", [], None, 8))
    w(STATE + PAUSED, 1, sc["paused"])
    kept = {at: size for at, size in heap.live.items()}
    for id, row in outcome_rows + question_rows:
        for at in (0x40, 0x58) if len(row) == OUTCOME_ROW else (0, 0x18):
            kept.pop(int.from_bytes(row[at + 8:at + 16], "little"), None)
    initial = {}
    read_templates(m, initial, sc["extra"])
    for at in initial:
        kept.pop(at)
    replies, registered = [], []

    def state():
        found = {}
        texts = [[[id, read_text(m, data + stride * i + 0x18 * k + first, found)] for i, (id, _) in enumerate(rows)]
                 for data, rows, stride, first in ((outcomes, outcome_rows, OUTCOME_ROW, 0x40),
                                                   (questions, question_rows, QUESTION_ROW, 0))
                 for k in range(2)]
        if any(name != "name" for rows in texts[::2] for _, name in rows):
            raise Halt("a name changed")
        templates = read_templates(m, found, sc["extra"])
        found.update(kept)
        if found != heap.live:
            raise Halt("live allocations")
        for data, rows, stride, holes in ((outcomes, outcome_rows, OUTCOME_ROW, (0x40, 0x70)),
                                          (questions, question_rows, QUESTION_ROW, (0, 0x30))):
            for i, (id, row) in enumerate(rows):
                now = mem.bytes_at(data + stride * i, stride)
                key_at = 0x98 if stride == OUTCOME_ROW else 0x70
                old = row[:key_at] + id.to_bytes(8, "little") + row[key_at + 8:]
                if now[:holes[0]] + now[holes[1]:] != old[:holes[0]] + old[holes[1]:]:
                    raise Halt("another field of a row changed")
        return dict(outcomes=texts[1], questions=texts[3], templates=templates)

    before = state()
    for vote in sc["votes"]:
        mem.put_bytes(VOTE, vote_bytes(heap, vote, sc["vote_form"]))
        mem.put_bytes(OUT, b"\xEE" * 0x70)
        calls.clear()
        if m.run(apply, {RDI: OUT, RSI: VOTE, RDX: STATE}) != OUT:
            raise Halt("return value is not the reply pointer")
        replies.append(reply(m))
        registered.append(list(calls))
        after = state()
    if seen is not None:
        seen |= m.seen
    if reached is not None:
        reached |= m.real.reached
    row = dict(name=sc["name"], paused=sc["paused"], stored=len(items) + sc["extra"], before=before, votes=sc["votes"],
               replies=replies, after=None if after == before else after)
    if any(registered):
        row["registered"] = registered
    return row


def line(row):
    return json.dumps(row, separators=(",", ":"), ensure_ascii=False, sort_keys=True)


def table(image, copy, patches=None, only=None, seen=None, reached=None):
    lines = []
    for sc in SCENARIOS:
        if only is not None and sc["name"] not in only:
            continue
        try:
            lines.append(line(run(image, copy, sc, patches, seen, reached)))
        except (Halt, EvidenceError, UnicodeDecodeError) as e:
            lines.append("halt %s: %s" % (sc["name"], e))
    return "\n".join(lines) + "\n"


# ---- the order of templates --------------------------------------------------------------------------------------------
COMPARE = 0x457D640
H1, H2 = (("a", 0),), (("a", 1),)
ORDERED = [template("t"), template("u"), template("ta"), template("")]
ORDERED += [template("t", r, n, d, h) for r in ("question", side("a", "b"), side("a", "c"), side("b", "a"), side("", "z"),
                                              parent("p"), parent("q"), parent("pp"), parent(""))
            for n, d, h in (("", "", ()), ("n", "", ()), ("", "d", ()), ("m", "e", ()), ("", "", H1), ("n", "d", H2))]
ORDERED += [template("t", hints=h) for h in (H2, (("b", 0),), (("aa", 0),), (("a", 0), ("b", 0)), (("a", 1), ("b", 0)),
                                           (("a", 0), ("c", 6)), tuple((k, 1) for k in KEYS),
                                           tuple((k, 1 + (i == 39)) for i, k in enumerate(KEYS)))]


def order_table(image, patches=None, step=1, seen=None):
    """compare(a, b) for all pairs; the hint maps of the two sides cycle through the four forms."""
    lines = [json.dumps(ORDERED, separators=(",", ":"), sort_keys=True)]
    pairs = [(i, j) for i in range(len(ORDERED)) for j in range(len(ORDERED))]
    row = []
    for n, (i, j) in enumerate(pairs[::step]):
        m, heap = machine(image, set(), patches)
        try:
            a, b = heap.take(TEMPLATE_ROW), heap.take(TEMPLATE_ROW)
            m.memory.put_bytes(a, template_bytes(heap, ORDERED[i], FORMS[n % 4]))
            m.memory.put_bytes(b, template_bytes(heap, ORDERED[j], FORMS[n // 4 % 4]))
            row.append({0: 0, 1: 1, 255: -1}[m.run(COMPARE, {RDI: a, RSI: b}) & 0xFF])
        except (Halt, EvidenceError, KeyError, MemoryError):
            row.append(None)
        if seen is not None:
            seen |= m.seen
    if step == 1:
        lines += [json.dumps(row[i:i + len(ORDERED)], separators=(",", ":"), sort_keys=True) for i in range(0, len(row), len(ORDERED))]
    else:
        lines.append(json.dumps(row, sort_keys=True))
    return "\n".join(lines) + "\n"


# ---- mutants -----------------------------------------------------------------------------------------------------------
# The rules of an outcome vote: the arm, the checks, the inserts and the setters. The template order is COMPARE.
MUTATED = (0x2C59960, 0x44C0660, 0x4525870, 0x44B8050, 0x448EC10, 0x448E3B0, 0x4492F10, 0x44C1CF0, 0x4525A80, 0x448D7B0,
           0x3C08910, 0x3C08D00, 0x3675D70)
HEAVY = ("grow", "limit_9989", "limit_9990")
_STATE = {}


def mutant(job):
    function, va, at, flipped = job
    image = _STATE["image"]
    if function == COMPARE:
        return "killed" if order_table(image, {at: flipped}, 7) != _STATE["order"] else "survived"
    for name, sc, good in _STATE["reach"].get(va, ()):
        try:
            if line(run(image, COPIES[0], sc, {at: flipped})) != good:
                return "killed"
        except Exception:  # noqa: BLE001 - the run or the reading of its state broke
            return "killed"
    return "survived"


def mutants(image, good):
    """Flip each conditional jump that the scenarios reach, one at a time, and rerun the scenarios that reach it."""
    good = {json.loads(x)["name"]: x for x in good.splitlines()}
    reach, order_seen = {}, set()
    for sc in SCENARIOS:
        if sc["name"].startswith(HEAVY):
            continue
        seen = set()
        run(image, COPIES[0], sc, seen=seen)
        for va in seen:
            reach.setdefault(va, []).append((sc["name"], sc, good[sc["name"]]))
    _STATE.update(image=image, reach=reach, order=order_table(image, None, 7, order_seen))
    jobs, rows = [], []
    for function in MUTATED + (COMPARE,):
        start, end = image.exact_fde(function)
        for row in decode_function(image, start, end):
            if row.op != "jcc":
                continue
            if row.va not in (order_seen if function == COMPARE else reach):
                rows.append((function, row.va, "unreached"))
                continue
            at = row.va + (1 if image.blob[image.offset(row.va)] == 0x0F else 0)
            jobs.append((function, row.va, at, image.blob[image.offset(at)] ^ 1))
    with multiprocessing.get_context("fork").Pool(6) as pool:
        rows += [(job[0], job[1], result) for job, result in zip(jobs, pool.imap(mutant, jobs, 4))]
    return sorted(rows)


def decode_function(image, start, end):
    """decode_range around the instructions of PACKED."""
    for va in sorted(x for x in PACKED if start <= x < end):
        if va > start:
            yield from decode_range(image, start, va)
        start = va + len(PACKED[va][0]) // 2
    yield from decode_range(image, start, end)


def copies(image):
    """The registrations of the other two copies are the targets of the calls at the same offsets."""
    out = []
    for label, apply, arm, *_ in COPIES:
        start, end = image.exact_fde(arm)
        if end - start != ARM_SIZE:
            raise SystemExit("size of the arm at %#x" % arm)
        image.exact_fde(apply)
        rows = {row.va - start: row for row in decode_range(image, start, end)}
        found = []
        for sites in REGISTRATIONS.values():
            targets = {rows[site - COPIES[0][2]].target for site in sites}
            if len(targets) != 1:
                raise SystemExit("registration calls of %s" % label)
            found.append(targets.pop())
        out.append((label, apply, arm, *found))
    if out[0] != COPIES[0]:
        raise SystemExit("central registrations")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--no-mutants", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    all_copies = copies(image)
    for c in all_copies:
        print("%s: apply %#x, arm %#x, registrations %s" % (*c[:3], " ".join("%#x" % x for x in c[3:])))
    if args.only:
        print(table(image, all_copies[0], only={s["name"] for s in SCENARIOS if args.only in s["name"]}))
        return
    tables, reached = [], {}
    for c in all_copies:
        reached[c[0]] = set()
        tables.append(table(image, c, reached=reached[c[0]]))
        print("%s: %d callees interpreted" % (c[0], len(reached[c[0]])))
    good = tables[0]
    halts = [x for x in good.splitlines() if x.startswith("halt")]
    if halts:
        raise SystemExit("\n".join(halts[:20]) + "\n%d halts" % len(halts))
    if any(t != good for t in tables):
        raise SystemExit("the copies differ")
    print("%d scenarios, identical in the three copies" % len(SCENARIOS))
    if args.write:
        CASES.write_text(good)
    elif CASES.read_text() != good:
        raise SystemExit("cases.jsonl differs from the derived table")
    order = order_table(image)
    if "null" in order:
        raise SystemExit("a template comparison halted")
    if args.write:
        ORDER.write_text(order)
    elif ORDER.read_text() != order:
        raise SystemExit("order.jsonl differs from the derived table")
    print("%d template comparisons" % (len(ORDERED) ** 2))
    if not args.no_mutants:
        rows = mutants(image, good)
        out = "function\taddress\tresult\n" + "".join("%#x\t%#x\t%s\n" % row for row in rows)
        if args.write:
            MUTANTS.write_text(out)
        elif MUTANTS.read_text() != out:
            raise SystemExit("mutants.tsv differs from the derived table")
        kinds = [row[2] for row in rows]
        print("conditional jumps: %d, killed %d, unreached %d, survived %d" % (
            len(rows), kinds.count("killed"), kinds.count("unreached"), kinds.count("survived")))
    print("PASS")


if __name__ == "__main__":
    main()
