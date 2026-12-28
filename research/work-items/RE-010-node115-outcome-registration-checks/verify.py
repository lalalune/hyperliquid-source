#!/usr/bin/env python3
"""RE-010 #3924: what node #115 checks before a vote registers a new outcome, question or named outcome.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
See README.md for the claims. Each line of cases.jsonl is one exchange state and one vote, run through the vote apply step
0x2913750 (and the timed and recording copies). Every callee is interpreted, among them the registrations 0x2c60f60,
0x2c5fa80 and 0x2c607e0, up to the first call of 0x2c5d4b0, which makes the tokens of one outcome. That call is recorded and
ends the run. The allocator and the libc memory functions are stubbed.

Without --write the derived tables must equal the committed files byte for byte. Standard library only.

    python3 research/work-items/RE-010-node115-outcome-registration-checks/verify.py [--write] [--no-mutants]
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

from x86_115 import R8, RCX, RDI, RDX, RSI, SHA256, Halt, decode_range, load_image  # noqa: E402

VOTE_PACKET = ROOT / "research/work-items/RE-010-node115-l1-vote-outcome/verify.py"
VOTE_SHA256 = "8c9acc13a1f9c2df8d5689abb277e427db718c1b978094ba74a506ae1b4c2025"
CASES, MUTANTS = HERE / "cases.jsonl", HERE / "mutants.tsv"
MAKE = {"central": 0x2C5D4B0}
# The last call of 0x2c60f60 (at +0x4c4) makes the tokens; the other copies call their own at the same offset.
MAKE_SITE = 0x2C61424 - 0x2C60F60
PAIR_ROW, TOKEN_ROW, LINK_ROW = 0x20, 0x158, 0x18


def load_votes():
    data = VOTE_PACKET.read_bytes()
    if hashlib.sha256(data).hexdigest() != VOTE_SHA256:
        raise SystemExit("l1-vote-outcome harness changed")
    spec = importlib.util.spec_from_file_location("l1_vote_outcome", VOTE_PACKET)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


V = load_votes()
STATE, OUT, VOTE = V.STATE, V.OUT, V.VOTE

# ---- scenarios -------------------------------------------------------------------------------------------------------
D = "description"
# Token 0 is the quote. The pair p has token p + 1 and the quote in `quotes`.
BASE = dict(tokens=6, pairs=5, next_outcome=10, next_question=5, outcomes_limit=100, questions_limit=100, daily_limit=50,
            today=0, quotes=[0, 0, 0, 0, 1],
            # Pairs of each token.
            links=[[], [0], [1], [2], [3], [4]],
            # id, name, description, tokens, owned by a deployer
            outcomes=[[1, "a", "x", [1, 2], 0], [2, "b", "x", [3, 4], 0], [3, "c", "y", [1, 2], 0]],
            # id, name, description, fallback, named
            questions=[[4, "q", "x", 1, [2]]],
            # outcome, its question
            associations=[[1, 4], [2, 4]])
SCENARIOS = []


def scenario(name, vote, **changes):
    SCENARIOS.append(dict(BASE, name=name, vote=vote, **changes))


def standalone(quote=0, name="new", description=D, sides=("Yes", "No")):
    return {"standalone": [quote, name, description, *sides]}


def named(question=4, quote=0, name="new", description=D, sides=("Yes", "No")):
    return {"associate": [question, quote, name, description, *sides]}


def question(quote=0, name="new", description=D, fallback=("other", D), children=(("one", D), ("two", D))):
    return {"question_tokens": [quote, name, description, *fallback, [list(c) for c in children]]}


KINDS = (("standalone", standalone), ("named", named), ("question", question))
for kind, vote in KINDS:
    scenario(kind, vote())
    for quote in (5, 6, 7, (1 << 64) - 1):
        scenario("%s_quote_%d" % (kind, quote), vote(quote=quote))
    for value in (999_996, 999_997, 999_998, 999_999, 1_000_000, 1_000_001, (1 << 64) - 1):
        scenario("%s_next_outcome_%d" % (kind, value), vote(), next_outcome=value)
        scenario("%s_next_question_%d" % (kind, value), vote(), next_question=value)
    for value in (0, 2, 3, 4, 5, 6, 7):
        scenario("%s_outcomes_limit_%d" % (kind, value), vote(), outcomes_limit=value)
        scenario("%s_questions_limit_%d" % (kind, value), vote(), questions_limit=value)
        scenario("%s_daily_limit_%d" % (kind, value), vote(), daily_limit=value)
        scenario("%s_today_%d" % (kind, value), vote(), daily_limit=5, today=value)
    for value in range(99_992, 100_002):
        scenario("%s_tokens_%d" % (kind, value), vote(), tokens=value)
        scenario("%s_pairs_%d" % (kind, value), vote(), pairs=value)
    for size in (0, 100, 101):
        scenario("%s_name_%d" % (kind, size), vote(name="n" * size))
    for size in (0, 3000, 3001):
        scenario("%s_description_%d" % (kind, size), vote(description="d" * size))
    for size in (0, 91, 101, 3001):
        scenario("%s_sides_%d" % (kind, size), vote(**({} if kind == "question" else {"sides": ("s" * size, "")})))
    for name, description in (("a", "x"), ("b", "x"), ("c", "y"), ("c", "x"), ("a", "y"), ("q", "x"), ("q", "y"), ("Q", "x")):
        scenario("%s_same_%s_%s" % (kind, name, description), vote(name=name, description=description))
        scenario("%s_same_%s_%s_alone" % (kind, name, description), vote(name=name, description=description),
                 outcomes=BASE["outcomes"][:1], associations=[[1, 4]], questions=[[4, "q", "x", 1, []]])
        scenario("%s_same_%s_%s_free" % (kind, name, description), vote(name=name, description=description),
                 associations=[[2, 4]])
    scenario("%s_empty_state" % kind, vote(), outcomes=[], questions=[], associations=[])
    # Two reasons at once, in the order of the checks.
    ORDER = (("quote", dict(tokens=0)), ("next_outcome", dict(next_outcome=1_000_000)), ("outcomes", dict(outcomes_limit=0)),
             ("next_question", dict(next_question=1_000_001)), ("questions", dict(questions_limit=0)), ("pairs", dict(pairs=100_000)),
             ("daily", dict(daily_limit=0)))
    for i, (a, x) in enumerate(ORDER):
        for b, y in ORDER[i + 1:]:
            scenario("%s_both_%s_%s" % (kind, a, b), vote(), **x, **y)
        scenario("%s_both_%s_name" % (kind, a), vote(description="d" * 3001), **x)

# Named outcomes: the question, its fallback and the pairs of the fallback's tokens.
for id in (0, 3, 5):
    scenario("named_question_%d" % id, named(question=id))
    scenario("named_question_%d_quote_9" % id, named(question=id, quote=9))
MORE = BASE["questions"] + [[7, "r", "x", 2, []], [8, "s", "x", 3, []]]
for id in (4, 7, 8, 9):
    scenario("named_questions_%d" % id, named(question=id), questions=MORE)
scenario("named_other_quote", named(quote=1))
scenario("named_fallback_missing", named(), questions=[[4, "q", "x", 77, [2]]])
scenario("named_fallback_missing_alone", named(), questions=[[4, "q", "x", 77, []]], outcomes=BASE["outcomes"][:1])
scenario("named_fallback_alone", named(), questions=[[4, "q", "x", 1, []]], outcomes=BASE["outcomes"][:1])
scenario("named_fallback_no_outcomes", named(), outcomes=[], associations=[])
scenario("named_child_missing", named(), questions=[[4, "q", "x", 1, [2, 55]]])
scenario("named_child_missing_after_same", named(name="b", description="x"), questions=[[4, "q", "x", 1, [2, 55]]])
scenario("named_child_missing_before_same", named(name="c", description="y"), questions=[[4, "q", "x", 1, [2, 3]]])
for first, second in (([], [1]), ([0], []), ([0, 1], [1]), ([0], [1, 2]), ([4], [1]), ([0], [4]), ([4], [4])):
    links = [[], first, second, [2], [3], [4]]
    scenario("named_links_%s_%s" % (first, second), named(), links=links)
    scenario("named_links_%s_%s_quote_1" % (first, second), named(quote=1), links=links)
OWNED = [[1, "a", "x", [1, 2], 1], *BASE["outcomes"][1:]]
scenario("named_owned", named(), outcomes=OWNED)
scenario("named_unset", named(), outcomes=[[1, "a", "x", [1, 2], 2], *BASE["outcomes"][1:]])
scenario("named_child_owned", named(), outcomes=[BASE["outcomes"][0], [2, "b", "x", [3, 4], 1]])
scenario("named_owned_daily", named(), outcomes=OWNED, daily_limit=0)
scenario("named_owned_pairs", named(quote=1), outcomes=OWNED)
MANY = [[100 + i, "m%d" % i, "x", [3, 4], 0] for i in range(110)]
for count in (99, 100, 101):
    scenario("named_%d" % count, named(), outcomes=BASE["outcomes"] + MANY, outcomes_limit=1000,
             questions=[[4, "q", "x", 1, [100 + i for i in range(count)]]])
scenario("named_same_last", named(name="m98", description="x"), outcomes=BASE["outcomes"] + MANY, outcomes_limit=1000,
         questions=[[4, "q", "x", 1, [100 + i for i in range(99)]]])
scenario("named_100_fallback_missing", named(), outcomes_limit=1000,
         questions=[[4, "q", "x", 77, [100 + i for i in range(100)]]])

# Questions: the fallback and the children.
for size in (0, 100, 101):
    if size <= 100:
        scenario("question_fallback_name_%d" % size, question(fallback=("n" * size, D)))
        scenario("question_child_name_%d" % size, question(children=(("one", D), ("n" * size, D))))
for size in (0, 3000, 3001):
    scenario("question_fallback_description_%d" % size, question(fallback=("other", "d" * size)))
    scenario("question_child_description_%d" % size, question(children=(("one", D), ("two", "d" * size), ("one", D))))
PAIR = ("one", D)
for label, fallback, children in (("fallback", PAIR, (PAIR,)), ("children", ("other", D), (PAIR, PAIR)),
                                  ("last", ("other", D), (("two", D), PAIR, ("three", D), PAIR)),
                                  ("name", ("one", "z"), (PAIR,)), ("description", ("other", D), (PAIR, ("two", D))),
                                  ("question", ("new", D), (("new", D),)), ("question_only", ("new", D), (PAIR,)),
                                  ("no_children", PAIR, ())):
    scenario("question_same_%s" % label, question(fallback=fallback, children=children))
scenario("question_same_stored_fallback", question(fallback=("a", "x")))
scenario("question_same_stored_children", question(children=(("b", "x"), ("c", "y"))))
CHILDREN = tuple(("n%02d" % (i * 37 % 100), D) for i in range(100))
scenario("question_100", question(children=CHILDREN), outcomes_limit=1000, daily_limit=101)
scenario("question_100_daily", question(children=CHILDREN), outcomes_limit=1000, daily_limit=100)
scenario("question_100_same", question(children=CHILDREN[:99] + CHILDREN[:1]), outcomes_limit=1000, daily_limit=101)
scenario("question_100_same_fallback", question(fallback=CHILDREN[70], children=CHILDREN), outcomes_limit=1000,
         daily_limit=101)
scenario("question_long_child_after_same", question(children=(PAIR, PAIR, ("two", "d" * 3001))))
scenario("question_long_fallback_after_question", question(name="q", description="x", fallback=("other", "d" * 3001)))
scenario("question_long_child_after_fallback", question(fallback=("other", "d" * 3001), children=(("one", "d" * 3001),)))


# ---- machine ---------------------------------------------------------------------------------------------------------
class Made(Exception):
    pass


def index_links(m, heap, at, rows):
    """The IndexMap from an outcome to its question: rows of 0x18 bytes with the key at +8."""
    return V.index_map(m, heap, at, [(key, value.to_bytes(8, "little") + bytes(0x10)) for key, value in rows], LINK_ROW, 8)


def index_map(m, heap, at, rows, stride, key_at):
    """V.index_map for any number of rows."""
    slots = 16
    while slots < 2 * len(rows):
        slots *= 2
    w, r = m.memory.write, m.memory.read
    data = heap.take(max(1, len(rows)) * stride)
    ctrl = heap.take(8 * slots + slots + 16, 0xFF) + 8 * slots
    keys = (0x0123456789ABCDEF, 0xFEDCBA9876543210)
    for i, (key, row) in enumerate(rows):
        m.memory.put_bytes(data + stride * i, row)
        w(data + stride * i + key_at, 8, key)
        hashed = m.run(V.HASH, {RDI: keys[0], RSI: keys[1], RDX: key})
        group, step = hashed & (slots - 1), 0
        while True:
            free = [(group + j) & (slots - 1) for j in range(16) if r(ctrl + ((group + j) & (slots - 1)), 1) == 0xFF]
            if free:
                break
            step += 16
            group = group + step & (slots - 1)
        slot = free[0]
        w(ctrl + slot, 1, hashed >> 57)
        if slot < 16:
            w(ctrl + slots + slot, 1, hashed >> 57)
        w(ctrl - 8 * (slot + 1), 8, i)
    for i, value in enumerate((max(1, len(rows)), data, len(rows), ctrl, slots - 1, 7 * slots // 8 - len(rows), len(rows)) + keys):
        w(at + 8 * i, 8, value)


SET = dict(keys=0x8, kstride=0x8, vals=0x8, vstride=0x0, len=0x62, edges=0x68, parent=0x0, pidx=0x60, leaf=0x68, internal=0xC8)


def id_set(heap, ids):
    """BTreeSet<u64> in the 0x18 bytes root, height and length."""
    w = heap.m.memory.write
    if not ids:
        return bytes(0x18)
    ids = sorted(ids)

    def node(rows, height):
        at = heap.take(SET["internal"] if height else SET["leaf"])
        w(at, 8, 0)
        w(at + SET["len"], 2, len(rows))
        for i, id in enumerate(rows):
            w(at + 8 + 8 * i, 8, id)
        return at
    if len(ids) <= 11:
        root, height = node(ids, 0), 0
    else:
        # One root over leaves of nine or ten keys.
        step = 10 if len(ids) % 10 else 11
        groups = [ids[i:i + step - 1] for i in range(0, len(ids), step)]
        root, height = node([ids[i] for i in range(step - 1, len(ids), step)], 1), 1
        for i, group in enumerate(groups):
            leaf = node(group, 0)
            w(leaf, 8, root)
            w(leaf + SET["pidx"], 2, i)
            w(root + SET["edges"] + 8 * i, 8, leaf)
    return b"".join(x.to_bytes(8, "little") for x in (root, height, len(ids)))


def run(image, copy, sc, patches=None, seen=None, reached=None):
    label, apply, arm, make = copy
    m, heap = V.machine(image, {make}, patches)
    mem, w = m.memory, m.memory.write
    u64 = lambda x: x.to_bytes(8, "little")  # noqa: E731
    made = []

    def read(at):
        _, ptr, size = (mem.read(at + 8 * i, 8) for i in range(3))
        return mem.bytes_at(ptr, V.limit(size)).decode() if size else ""

    def make_tokens(mm):
        """0x2c5d4b0(out, state, deployer, quote, name and description, sides, fee scale)."""
        regs = mm.regs
        if regs[RSI] != STATE or mem.bytes_at(regs[RDX], 20) != bytes(20):
            raise Halt("registration arguments")
        texts, sides = regs[R8], regs[9]
        made.extend([regs[RCX], read(texts), read(texts + 0x18), read(sides), read(sides + 0x18), mm.xmm[0] & (1 << 64) - 1])
        raise Made
    m.calls = {make: make_tokens}
    mem.put_bytes(STATE, bytes(0x5900))
    outcomes = []
    for id, name, description, tokens, owner in sc["outcomes"]:
        row = b"\x21" * 0x18 + u64(tokens[0]) + b"\x22" * 0x18 + u64(tokens[1]) + V.text(heap, name) + \
            V.text(heap, description) + u64(0x3FE0000000000000 + id) + bytes([owner]) + (b"\x99" * 20 if owner else bytes(20))
        outcomes.append((id, row + bytes(V.OUTCOME_ROW - len(row))))
    questions = []
    for id, name, description, fallback, children in sc["questions"]:
        row = V.text(heap, name) + V.text(heap, description) + u64(fallback) + id_set(heap, children)
        questions.append((id, row + bytes(V.QUESTION_ROW - len(row))))
    index_map(m, heap, STATE + V.OUTCOMES, outcomes, V.OUTCOME_ROW, 0x98)
    index_map(m, heap, STATE + V.QUESTIONS, questions, V.QUESTION_ROW, 0x70)
    index_links(m, heap, STATE + 0x120, sc["associations"])
    pairs = heap.take(PAIR_ROW * len(sc["quotes"]))
    for i, quote in enumerate(sc["quotes"]):
        w(pairs + PAIR_ROW * i, 8, i + 1)
        w(pairs + PAIR_ROW * i + 8, 8, quote)
    tokens = heap.take(TOKEN_ROW * len(sc["links"]))
    for i, links in enumerate(sc["links"]):
        w(tokens + TOKEN_ROW * i + 0x60, 8, len(links))
        ptr = heap.take(8 * len(links)) if links else 8
        w(tokens + TOKEN_ROW * i + 0x58, 8, ptr)
        for j, pair in enumerate(links):
            w(ptr + 8 * j, 8, pair)
    for at, value in ((0x98, pairs), (0xA0, sc["pairs"]), (0xB0, tokens), (0xB8, sc["tokens"]), (0x238, sc["next_outcome"]),
                      (0x240, sc["next_question"]), (0x250, sc["today"]), (0x260, sc["daily_limit"]), (0x268, 0), (0x278, 0),
                      (0x280, sc["outcomes_limit"]), (0x288, sc["questions_limit"])):
        w(STATE + at, 8, value)
    mem.put_bytes(STATE + V.TEMPLATES, V.map_bytes(heap, "rows", [], None, 8))
    mem.put_bytes(STATE + V.VENUES, V.map_bytes(heap, "rows", [], None, 8))
    before = mem.bytes_at(STATE, 0x5900)
    kept = dict(heap.live)
    mem.put_bytes(VOTE, V.vote_bytes(heap, sc["vote"], "rows"))
    mem.put_bytes(OUT, b"\xEE" * 0x70)
    try:
        if m.run(apply, {RDI: OUT, RSI: VOTE, RDX: STATE}) != OUT:
            raise Halt("return value is not the reply pointer")
        reply = V.reply(m)
        if not isinstance(reply, str) and reply[0] == 0xFA:
            reply.append(mem.read(OUT + 8, 8))
        if heap.live != kept:
            raise Halt("live allocations")
    except Made:
        reply = {"make": made}
    if mem.bytes_at(STATE, 0x5900) != before:
        raise Halt("the state changed")
    if seen is not None:
        seen |= m.seen
    if reached is not None:
        reached |= m.real.reached
    return json.dumps(dict(sc, reply=reply), separators=(",", ":"))


def table(image, copy, patches=None, reached=None):
    lines = []
    for sc in SCENARIOS:
        try:
            lines.append(run(image, copy, sc, patches, reached=reached))
        except Exception as e:  # noqa: BLE001 - listed, and refused by main
            lines.append("halt %s: %s %s" % (sc["name"], type(e).__name__, e))
    return "\n".join(lines) + "\n"


# ---- mutants ---------------------------------------------------------------------------------------------------------
MUTATED = (0x2C60F60, 0x2C5FA80, 0x2C607E0, 0x3C0A180, 0x3C0A5B0, 0x3C0A790, 0x3C0A360, 0x3C098E0, 0x3C07530, 0x46DFAB0)
_STATE = {}


def mutant(job):
    function, va, at, flipped = job
    for sc, good in _STATE["reach"][va]:
        try:
            if run(_STATE["image"], _STATE["copy"], sc, {at: flipped}) != good:
                return "killed"
        except Exception:  # noqa: BLE001 - the run or the reading of its state broke
            return "killed"
    return "survived"


def mutants(image, copy, good):
    reach = {}
    for sc, line in zip(SCENARIOS, good.splitlines()):
        seen = set()
        run(image, copy, sc, seen=seen)
        for va in seen:
            reach.setdefault(va, []).append((sc, line))
    _STATE.update(image=image, copy=copy, reach=reach)
    jobs, rows = [], []
    for function in MUTATED:
        for row in decode_range(image, *image.exact_fde(function)):
            if row.op != "jcc":
                continue
            if row.va not in reach:
                rows.append((function, row.va, "unreached"))
                continue
            at = row.va + (1 if image.blob[image.offset(row.va)] == 0x0F else 0)
            jobs.append((function, row.va, at, image.blob[image.offset(at)] ^ 1))
    with multiprocessing.get_context("fork").Pool(6) as pool:
        rows += [(job[0], job[1], result) for job, result in zip(jobs, pool.imap(mutant, jobs, 4))]
    return sorted(rows)


def copies(image):
    out = []
    for label, apply, arm, outcome, _, _ in V.copies(image):
        start, end = image.exact_fde(outcome)
        targets = [row.target for row in decode_range(image, start, end) if row.va == start + MAKE_SITE]
        image.exact_fde(targets[0])
        out.append((label, apply, arm, targets[0]))
    if out[0][3] != MAKE["central"]:
        raise SystemExit("central token registration")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--no-mutants", action="store_true")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    all_copies = copies(image)
    tables = []
    for c in all_copies:
        reached = set()
        tables.append(table(image, c, reached=reached))
        print("%s: apply %#x, tokens %#x, %d callees interpreted" % (c[0], c[1], c[3], len(reached)))
    good = tables[0]
    halts = [x for t in tables for x in t.splitlines() if x.startswith("halt")]
    if halts:
        raise SystemExit("\n".join(halts[:20]) + "\n%d halts" % len(halts))
    if any(t != good for t in tables):
        raise SystemExit("the copies differ")
    names = [sc["name"] for sc in SCENARIOS]
    if len(set(names)) != len(names):
        raise SystemExit("a name is used twice")
    print("%d scenarios, identical in the three copies" % len(SCENARIOS))
    if args.write:
        CASES.write_text(good, encoding="utf-8")
    elif CASES.read_text(encoding="utf-8") != good:
        raise SystemExit("cases.jsonl differs from the derived table")
    if not args.no_mutants:
        rows = mutants(image, all_copies[0], good)
        out = "function\taddress\tresult\n" + "".join("%#x\t%#x\t%s\n" % row for row in rows)
        if args.write:
            MUTANTS.write_text(out, encoding="utf-8")
        elif MUTANTS.read_text(encoding="utf-8") != out:
            raise SystemExit("mutants.tsv differs from the derived table")
        kinds = [row[2] for row in rows]
        print("conditional jumps: %d, killed %d, unreached %d, survived %d" % (
            len(rows), kinds.count("killed"), kinds.count("unreached"), kinds.count("survived")))
    print("PASS")


if __name__ == "__main__":
    main()
