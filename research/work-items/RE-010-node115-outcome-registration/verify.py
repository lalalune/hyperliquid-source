#!/usr/bin/env python3
"""RE-010 #3924: how node #115 makes the outcomes, tokens and questions of a decided vote (0x2c5d4b0).

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
See README.md for the claims. Each line of cases.jsonl is one exchange state and a list of votes, which run one after the
other through the vote apply step 0x2913750 (and the timed and recording copies) from entry to return. The callees that
change the spot tokens and pairs, send tokens, write events or scan the holders are served by Python and listed in LEDGER;
their arguments are part of the table. Everything else is interpreted.

Without --write the derived tables must equal the committed files byte for byte. Standard library only.

    python3 research/work-items/RE-010-node115-outcome-registration/verify.py [--write] [--no-mutants]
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

from x86_115 import R8, R9, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, decode_range, load_image  # noqa: E402

CHECKS_PACKET = ROOT / "research/work-items/RE-010-node115-outcome-registration-checks/verify.py"
CHECKS_SHA256 = "8ba3d958cee9772fd87c60ff68f8be9fbd57698f5984cd324c12214637d3c216"
CASES, MUTANTS = HERE / "cases.jsonl", HERE / "mutants.tsv"


def load_checks():
    data = CHECKS_PACKET.read_bytes()
    if hashlib.sha256(data).hexdigest() != CHECKS_SHA256:
        raise SystemExit("outcome-registration-checks harness changed")
    spec = importlib.util.spec_from_file_location("outcome_registration_checks", CHECKS_PACKET)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load_checks()
V, T = R.V, R.V.T
STATE, OUT, VOTE = V.STATE, V.OUT, V.VOTE
OK, MAX, MIN = V.OK, (1 << 64) - 1, 1 << 63

# The callees served by Python: central address, and where it is called from (caller, offset of the call).
MAKE, CREATE, LINK, QUESTION = 0x2C5D4B0, 0x2C5CCE0, 0x2C21EC0, 0x2C5D0F0
LEDGER = {
    "register_token": (0x2C54DE0, CREATE, 0x2C5CD90),
    "user_genesis": (0x2C55A20, CREATE, 0x2C5CF88),
    "genesis": (0x2C52480, CREATE, 0x2C5CFC9),
    "register_pair": (0x2C53850, MAKE, 0x2C5E407),
    "liquidity": (0x2C57090, MAKE, 0x2C5E4E3),
    "events": (0x241A3C0, MAKE, 0x2C5E2BA),
    "send": (0x2BFD360, 0x2C219D0, 0x2C21CA7),
}
# Shared by the three copies: the alert, a user's balances, the parallel scan of the holders of a token.
ALERT, BALANCES, HOLDERS = 0x4524E40, 0x4716CC0, 0x3C6DDD0
NO_BALANCES, NO_BALANCES_ONCE = 0x64FD958, 0x64FD9A8
# The books (+0x3ae0) come after what one copy of the state has more.
BOOKS_AT = 0x2C5E18B
TOKEN_ROW, PAIR_ROW, BOOK_ROW, EVENT_ROW = 0x158, 0x20, 0x120, 0x2C8
ROOM = 80

# ---- scenarios -------------------------------------------------------------------------------------------------------
standalone, named, question = R.standalone, R.named, R.question
# Tokens 0 and 1 are quote tokens, 2 to 5 those of the outcomes 1 and 2. Tokens 6 and up are free.
BASE = dict(quotes={0: 0, 1: 0}, frozen=[], free=[], free_from=0, unowned=[], next_outcome=10, next_question=5, today=3,
            outcomes=[[1, "a", "x", [2, 3]], [2, "b", "x", [4, 5]]],
            questions=[[4, "q", "x", 1, [2]]], associations=[[1, 4], [2, 4]], owned={2: 1, 3: 1, 4: 2, 5: 2},
            pairs=[[2, 0], [3, 0], [4, 0], [5, 0]], tokens=6, holders=[], fail={}, limit=100, scale=0)
SCENARIOS = []


def scenario(name, *votes, **changes):
    SCENARIOS.append(dict(BASE, name=name, votes=list(votes), **changes))


def spare(*links, **kw):
    """Free tokens from 6 on, each with the pairs of the given quotes."""
    pairs = list(BASE["pairs"])
    for i, quotes in enumerate(links):
        pairs += [[6 + i, q] for q in quotes]
    free = list(range(6, 6 + len(links)))
    return dict(dict(tokens=6 + len(links), pairs=pairs, free=free), **kw)


KINDS = (("standalone", standalone), ("named", named), ("question", question))
for kind, vote in KINDS:
    scenario(kind, vote())
    scenario("%s_quote_1" % kind, vote(quote=1), pairs=[[t, 1] for t in (2, 3, 4, 5)])
    scenario("%s_empty_state" % kind, vote(), outcomes=[], questions=[], associations=[], owned={}, pairs=[], tokens=2)
    for quotes in ({}, {1: 0}, {0: 1}, {0: 1, 1: 0}, {0: 0}):
        scenario("%s_quotes_%s" % (kind, "".join("%d%d" % x for x in quotes.items())), vote(), quotes=quotes)
    scenario("%s_quote_tree" % kind, vote(), quote_form="tree1")
    scenario("%s_quote_frozen" % kind, vote(), frozen=[0])
    scenario("%s_other_frozen" % kind, vote(), frozen=[1])
    for label, links in (("one", [[]]), ("two", [[], []]), ("three", [[], [], []]), ("paired", [[0], [0]]),
                         ("half", [[0], []]), ("half2", [[], [0]]), ("other_quote", [[1], [1]]), ("mixed", [[1], [0], [], [1]]),
                         ("two_pairs", [[0, 0], [0, 1], [0]]), ("two_pairs_only", [[0, 1], [0, 1]])):
        scenario("%s_free_%s" % (kind, label), vote(), **spare(*links))
    for first in (6, 7, 8, 9, 10, 11):
        scenario("%s_free_from_%d" % (kind, first), vote(), **spare([0], [], [], [], free_from=first))
    scenario("%s_free_twelve" % kind, vote(), vote(name="again"), **spare(*[[1]] * 11, [], [], [], []))
    scenario("%s_free_first_not_unowned" % kind, vote(), **spare([], [], unowned=[6]))
    scenario("%s_free_second_not_unowned" % kind, vote(), **spare([], [], unowned=[7]))
    scenario("%s_free_first_taken" % kind, vote(), **spare([], [], owned={**BASE["owned"], **{6: 1}}))
    scenario("%s_free_second_taken" % kind, vote(), **spare([], [], owned={**BASE["owned"], **{7: 1}}))
    scenario("%s_free_taken_and_not_unowned" % kind, vote(), **spare([], [], unowned=[6], owned={**BASE["owned"], **{7: 1}}))
    for size in (0, 100, 101):
        if kind != "question":
            scenario("%s_side_%d_first" % (kind, size), vote(sides=("s" * size, "No")))
            scenario("%s_side_%d_second" % (kind, size), vote(sides=("Yes", "s" * size)))
            scenario("%s_side_%d_both" % (kind, size), vote(sides=("s" * size, "t" * size)))
    if kind != "question":
        scenario("%s_long_side_before_tokens" % kind, vote(sides=("s" * 101, "No")), fail={"register_token": 0})
        scenario("%s_long_side_after_quote" % kind, vote(sides=("s" * 101, "No")), quotes={})
    for step in ("register_token", "user_genesis", "genesis", "register_pair", "liquidity"):
        for n in range(8 if kind == "question" else 3):
            scenario("%s_fail_%s_%d" % (kind, step, n), vote(), vote(name="later"), fail={step: n})
    scenario("%s_fail_both_tokens" % kind, vote(), fail={"register_token": 0, "genesis": 0})
    scenario("%s_id_there" % kind, vote(), next_outcome=2)
    scenario("%s_id_there_later" % kind, vote(), next_outcome=1, outcomes=[[2, "b", "x", [4, 5]], [1, "a", "x", [2, 3]]])
    for value in (999_996, 999_997, 999_998, 999_999):
        scenario("%s_next_outcome_%d" % (kind, value), vote(), next_outcome=value)
    scenario("%s_next_question_999999" % kind, vote(), next_question=999_999)
    for value in (3, 4, 5, 6):
        scenario("%s_limit_%d" % (kind, value), vote(), limit=value)
    scenario("%s_same_sides" % kind, vote(**({} if kind == "question" else {"sides": ("Yes", "Yes")})))
    scenario("%s_long_texts" % kind, vote(name="n" * 100, description="d" * 3000))

# The number at +0x70 of the fallback, a double.
for kind, vote in KINDS:
    scenario("%s_scale" % kind, vote(), scale=0x3FE0000000000000)

# Growth of the maps, and what one vote leaves for the next.
scenario("many_standalone", *(standalone(name="n%d" % i) for i in range(18)))
scenario("many_named", *(named(name="n%d" % i) for i in range(18)))
scenario("many_questions", *(question(name="n%d" % i, children=(("c", "%d" % i),)) for i in range(14)))
scenario("named_after_question", question(), named(question=5, name="three"), named(question=5, name="other"),
         named(question=5, name="one"), standalone(name="one"))
for count in (0, 1, 3, 12, 30):
    children = tuple(("c%02d" % (i * 7 % 30), "%d" % i) for i in range(count))
    scenario("question_%d" % count, question(children=children))
scenario("question_row_there", question(), next_question=4)
scenario("question_uses_free", question(), **spare([], [], [0], [], [], []))
scenario("question_uses_some", question(), **spare([], [], []))
scenario("named_of_tree", named(), **dict(outcomes=BASE["outcomes"] + [[20 + i, "m%d" % i, "x", [4, 5]] for i in range(14)],
                                          questions=[[4, "q", "x", 1, [2] + [20 + i for i in range(14)]]]))
scenario("named_other_question", named(question=7), questions=[[4, "q", "x", 1, [2]], [7, "r", "x", 3, []]],
         outcomes=BASE["outcomes"] + [[3, "c", "y", [6, 7]]], tokens=8, pairs=BASE["pairs"] + [[6, 0], [7, 0]],
         associations=[[1, 4], [2, 4], [3, 7]], owned={**BASE["owned"], **{6: 3, 7: 3}})
# Holders of the first token of the fallback.
A, B, C = "11" * 20, "22" * 20, "33" * 20
for label, holders in (("one", [[A, 5]]), ("three", [[A, 5], [B, 1 << 40], [C, 1]]), ("all", [[A, MAX]]),
                       ("too_many", [[A, MAX], [B, 1]]), ("max", [[A, MAX - 1], [B, 1]])):
    scenario("named_holders_%s" % label, named(), holders=holders)
    for n in range(len(holders)):
        scenario("named_holders_%s_fail_%d" % (label, n), named(), holders=holders, fail={"send": n})
# The sum goes on after an overflow.
for label, amounts in (("twice", [MAX, 1, 1]), ("later", [1, MAX, 0, 2]), ("last", [MAX - 2, 2, 1])):
    scenario("named_holders_over_%s" % label, named(), holders=[[u, n] for u, n in zip((A, B, C, "44" * 20), amounts)])
scenario("question_holders", question(), holders=[[A, 5], [B, 6]])


# ---- machine ---------------------------------------------------------------------------------------------------------
def u64(x):
    return x.to_bytes(8, "little")


def index_map(m, heap, at, rows, stride, key_at):
    """R.index_map with the hashes in the rows, 8 bytes before the key."""
    R.index_map(m, heap, at, rows, stride, key_at)
    r, w = m.memory.read, m.memory.write
    for i, (key, _) in enumerate(rows):
        w(r(at + 8, 8) + stride * i + key_at - 8, 8, m.run(V.HASH, {RDI: r(at + 0x38, 8), RSI: r(at + 0x40, 8), RDX: key}))


def read_index(m, at, stride, key_at, found):
    r = m.memory.read
    cap, data, size, ctrl, mask = (r(at + 8 * i, 8) for i in range(5))
    if cap:
        found[data] = cap * stride
    if mask:
        found[ctrl - 8 * (mask + 1)] = 9 * (mask + 1) + 16
    if r(at + 0x30, 8) != size:
        raise Halt("map length")
    rows = [(r(data + stride * i + key_at, 8), data + stride * i) for i in range(V.limit(size))]
    keys = [r(at + 0x38, 8), r(at + 0x40, 8)]
    for i, (key, row) in enumerate(rows):
        hashed = m.run(V.HASH, {RDI: keys[0], RSI: keys[1], RDX: key})
        if r(row + key_at - 8, 8) != hashed:
            raise Halt("hash of a row")
        if not any(r(ctrl - 8 * (s + 1), 8) == i and r(ctrl + s, 1) == hashed >> 57 for s in range(mask + 1)):
            raise Halt("row without a slot")
    return rows


def read_set(m, at, found):
    r = m.memory.read
    out = []

    def walk(node, height):
        found[node] = R.SET["internal"] if height else R.SET["leaf"]
        size = r(node + R.SET["len"], 2)
        for i in range(size):
            if height:
                walk(r(node + R.SET["edges"] + 8 * i, 8), height - 1)
            out.append(r(node + 8 + 8 * i, 8))
        if height:
            walk(r(node + R.SET["edges"] + 8 * size, 8), height - 1)
    if r(at, 8):
        walk(r(at, 8), r(at + 8, 8))
    if len(out) != r(at + 0x10, 8) or out != sorted(set(out)):
        raise Halt("set")
    return out


def system(token):
    return bytes([0x32]) + bytes(11) + token.to_bytes(8, "big")


class Exchange:
    def __init__(self, image, copy, sc, patches=None):
        self.sc, self.copy, self.image = sc, copy, image
        self.m, self.heap = V.machine(image, set(copy["ledger"].values()) | {ALERT, BALANCES, HOLDERS}, patches)
        m, heap, w = self.m, self.heap, self.m.memory.write
        put = m.memory.put_bytes
        self.log, self.counts, self.balances = [], {}, {}
        put(STATE, bytes(0x5900))
        rows = []
        for id, name, description, tokens in sc["outcomes"]:
            scale = sc["scale"] if id == 1 else 0
            row = V.text(heap, "Yes") + u64(tokens[0]) + V.text(heap, "No") + u64(tokens[1]) + V.text(heap, name) + \
                V.text(heap, description) + u64(scale) + bytes(0x28)
            rows.append((id, row))
        index_map(m, heap, STATE + V.OUTCOMES, rows, V.OUTCOME_ROW, 0x98)
        rows = [(id, V.text(heap, name) + V.text(heap, description) + u64(fallback) + R.id_set(heap, children) + bytes(0x28))
                for id, name, description, fallback, children in sc["questions"]]
        index_map(m, heap, STATE + V.QUESTIONS, rows, V.QUESTION_ROW, 0x70)
        index_map(m, heap, STATE + 0x120, [(k, bytes(0x10) + u64(v)) for k, v in sc["associations"]], 0x18, 8)
        index_map(m, heap, STATE + 0xD8, [(k, bytes(0x10) + u64(v)) for k, v in sc["owned"].items()], 0x18, 8)
        put(STATE + 0x290, R.id_set(heap, sc["free"]))
        T.put_map(heap, STATE + 0x378, sc.get("quote_form", "rows"), [(u64(k), u64(v)) for k, v in sorted(sc["quotes"].items())],
                  QUOTES, 0x10)
        put(STATE + V.TEMPLATES, V.map_bytes(heap, "rows", [], None, 8))
        put(STATE + V.VENUES, V.map_bytes(heap, "rows", [], None, 8))
        books = STATE + copy["books"]
        for at, stride in ((STATE + 0x98, PAIR_ROW), (STATE + 0xB0, TOKEN_ROW), (books, BOOK_ROW)):
            w(at, 8, heap.take(stride * (ROOM + sc["tokens"]), 0))
        # The supply of each token (+0x590), rows of 0x10 bytes.
        for i, value in enumerate((ROOM + sc["tokens"], heap.take(0x10 * (ROOM + sc["tokens"])), 0, 0)):
            w(STATE + 0x590 + 8 * i, 8, value)
        for token in range(sc["tokens"]):
            self.add_token()
            self.add_supply(token)
            if token not in sc["unowned"]:
                self.balances[system(token)] = MAX
            w(self.token(token) + 0x10, 1, token in sc["frozen"])
        for base, quote in sc["pairs"]:
            self.add_pair(base, quote, 7)
        for at, value in ((0x238, sc["next_outcome"]), (0x240, sc["next_question"]), (0x250, sc["today"]), (0x260, 1000),
                          (0x258, sc["free_from"]), (0x280, sc["limit"]), (0x288, 100)):
            w(STATE + at, 8, value)
        # The default for a user without balances, as its constructor leaves it.
        m.memory.statics.update({NO_BALANCES + 8 * i: value for i, value in enumerate((0, 8, 0, 0))})
        m.memory.statics[NO_BALANCES_ONCE] = 0
        m.calls = {copy["ledger"][name]: getattr(self, name) for name in LEDGER}
        m.slots[ALERT] = self.alert
        m.calls.update({BALANCES: self.find_balances, HOLDERS: self.find_holders})

    def token(self, i):
        return self.m.memory.read(STATE + 0xB0, 8) + TOKEN_ROW * i

    def add_token(self):
        r, w = self.m.memory.read, self.m.memory.write
        n = r(STATE + 0xB8, 8)
        w(STATE + 0xB8, 8, n + 1)
        links = self.heap.take(8 * 24)
        self.heap.live.pop(links)
        w(self.token(n) + 0x58, 8, links)
        return n

    def add_supply(self, token):
        r, w = self.m.memory.read, self.m.memory.write
        n = r(STATE + 0x5A8, 8)
        self.m.memory.put_bytes(r(STATE + 0x598, 8) + 0x10 * n, u64(token) + u64(MAX))
        w(STATE + 0x5A8, 8, n + 1)

    def add_pair(self, base, quote, price):
        r, w = self.m.memory.read, self.m.memory.write
        books = STATE + self.copy["books"]
        n = r(STATE + 0xA0, 8)
        at = r(STATE + 0x98, 8) + PAIR_ROW * n
        w(at, 8, base)
        w(at + 8, 8, quote)
        w(STATE + 0xA0, 8, n + 1)
        row, count = self.token(base), r(self.token(base) + 0x60, 8)
        w(r(row + 0x58, 8) + 8 * count, 8, n)
        w(row + 0x60, 8, count + 1)
        w(r(books, 8) + BOOK_ROW * n + 0x108, 8, price)
        w(books + 8, 8, n + 1)
        return n

    # -- served callees ----------------------------------------------------------------------------------------------
    def finish(self, name, value, effect=lambda: 0):
        """The n-th call of a kind may fail: a reply with a tag and no effect."""
        n = self.counts.get(name, 0)
        self.counts[name] = n + 1
        regs, w = self.m.regs, self.m.memory.write
        failed = self.sc["fail"].get(name) == n
        self.log.append([name, *value] + ["failed"] * failed)
        out = regs[RDI]
        self.m.memory.put_bytes(out, b"\xDD" * 0x70)
        w(out, 2, 0xEE if failed else OK)
        if not failed:
            w(out + 8, 8, effect() or 0)
        else:
            # 0xee carries a static text.
            w(out + 8, 8, 0x7BC06B)
            w(out + 0x10, 8, 14)
        regs[RAX] = out

    def zero(self, at):
        if self.m.memory.bytes_at(at, 20) != bytes(20):
            raise Halt("not the zero address")

    def stack(self, i):
        return self.m.memory.read(self.m.regs[RSP] + 8 + 8 * i, 8)

    def string(self, at):
        r = self.m.memory.read
        return self.m.memory.bytes_at(r(at + 8, 8), V.limit(r(at + 0x10, 8))).decode()

    def register_token(self, m):
        spec = m.regs[RCX]
        self.zero(m.regs[RDX])
        name = self.string(spec)
        # The callee owns the name.
        self.drop(spec)
        self.finish("register_token", [name, *m.memory.bytes_at(spec + 0x18, 2), m.regs[R8], m.regs[R9]], self.add_token)

    def user_genesis(self, m):
        self.zero(m.regs[RDX])
        token, item = m.regs[RCX], m.regs[R8]
        to, amount = m.memory.bytes_at(item, 20), self.string(item + 0x18)
        if m.regs[R9] != 1 or self.stack(0) != 8 or self.stack(1) or self.stack(2):
            raise Halt("userGenesis arguments %s" % [self.stack(i) for i in range(-1, 4)])

        def effect():
            self.balances[to] = int(amount)
        self.finish("user_genesis", [token, to.hex(), amount], effect)

    def genesis(self, m):
        supply = m.memory.bytes_at(m.regs[R8], V.limit(m.regs[R9])).decode()
        token = m.regs[RCX]
        if m.regs[RDX] != 0:
            raise Halt("genesis arguments")
        self.finish("genesis", [token, supply, self.stack(0) & 0xFFFFFFFF], lambda: self.add_supply(token))

    def register_pair(self, m):
        r = m.memory.read
        self.zero(m.regs[RDX])
        base, quote = r(m.regs[RCX], 8), r(m.regs[RCX] + 8, 8)
        price = m.memory.bytes_at(m.regs[R8], 16).hex()
        self.finish("register_pair", [base, quote, price], lambda: self.add_pair(base, quote, 9))

    def liquidity(self, m):
        self.zero(m.regs[RDX])
        self.finish("liquidity", [m.regs[RCX], self.string(m.regs[R8]), self.string(m.regs[R9]), self.stack(0), self.stack(1)])

    def drop(self, at):
        r = self.m.memory.read
        if r(at, 8) and self.heap.live.pop(r(at + 8, 8), None) != r(at, 8):
            raise Halt("text of an event")

    def events(self, m):
        """Vec of rows of 0x2c8 bytes, which the callee owns. Tag 7 is an outcome, a question or a question's new outcome."""
        r = m.memory.read
        cap, data, size = (r(m.regs[RDI] + 8 * i, 8) for i in range(3))
        if m.regs[RSI] != STATE or cap < size or size != 1 or self.heap.live.pop(data) != cap * EVENT_ROW:
            raise Halt("events")
        if r(data, 8) != 7:
            raise Halt("event tag")
        at, found = data + 8, {}
        if r(at, 8) == MIN + 1:
            row = ["question", r(at + 0x70, 8), self.question(at + 8, found)]
        else:
            row = ["outcome", r(at + 0x90, 8), self.outcome(at, found)]
        for ptr, count in found.items():
            if self.heap.live.pop(ptr, None) != count:
                raise Halt("event allocation")
        self.log.append(["event", *row])

    def send(self, m):
        r = m.memory.read
        at = m.regs[RDX]
        words = [r(at + o, 8) for o in (0, 0x10, 0x30)]
        if words != [0, 1, 0] or r(at + 0xB0, 1):
            raise Halt("send arguments %s" % words)
        self.finish("send", [m.memory.bytes_at(at + 0x88, 20).hex(), m.memory.bytes_at(at + 0x9C, 20).hex(), r(at + 0x20, 8),
                             r(at + 0x28, 8)])

    def alert(self, m):
        # Each copy has its own record of the same source location.
        path, line, column = self.image.location(m.regs[RSI], self.image.relative())
        self.log.append(["alert", m.regs[RDI], "%s:%d:%d" % (path, line, column)])

    def find_balances(self, m):
        user = m.memory.bytes_at(m.regs[RSI], 20)
        if m.regs[RDI] != STATE + 0x3F0:
            raise Halt("balances of another map")
        if user not in self.balances:
            m.regs[RAX] = 0
            return
        token = int.from_bytes(user[12:], "big")
        live = dict(self.heap.live)
        at = self.heap.take(0x20)
        T.put_map(self.heap, at, "rows", [(u64(token), u64(self.balances[user]) + bytes(0x10))], None, 0x20)
        self.heap.live = live
        m.regs[RAX] = at

    def find_holders(self, m):
        """0x3c6ddd0(out, map with its context) runs on other threads: rows of 0x28 bytes, an address, the token to send, amount."""
        r, w = m.memory.read, m.memory.write
        context = r(m.regs[RSI] + 0x10, 8)
        fallback, new = r(r(context + 8, 8), 8), r(r(context + 0x10, 8), 8)
        if m.memory.bytes_at(r(context, 8), 20) != system(fallback):
            raise Halt("holders context")
        # Nobody holds the tokens that a vote has made.
        holders = self.sc["holders"] if fallback == 2 else []
        self.log.append(["holders", fallback])
        ptr = self.heap.take(0x28 * len(holders)) if holders else 8
        for i, (user, amount) in enumerate(holders):
            m.memory.put_bytes(ptr + 0x28 * i, bytes.fromhex(user) + bytes(4) + u64(new) + u64(amount))
        for i, value in enumerate((len(holders), ptr, 0, len(holders))):
            w(m.regs[RDI] + 8 * i, 8, value)
        m.regs[RAX] = m.regs[RDI]

    # -- the state after a vote --------------------------------------------------------------------------------------
    def outcome(self, at, found):
        r = self.m.memory.read
        text = lambda o: V.read_text(self.m, at + o, found)  # noqa: E731
        owner = self.m.memory.bytes_at(at + 0x78, 21)
        if owner != bytes(21):
            raise Halt("owner %s" % owner.hex())
        return dict(name=text(0x40), description=text(0x58), sides=[text(0), text(0x20)], tokens=[r(at + 0x18, 8), r(at + 0x38, 8)],
                    scale=r(at + 0x70, 8))

    def question(self, at, found):
        # A second set, of settled outcomes by inference. A new one has no root; its height is not written.
        if self.m.memory.read(at + 0x50, 8) or self.m.memory.read(at + 0x60, 8):
            raise Halt("the second set of a question")
        return dict(name=V.read_text(self.m, at, found), description=V.read_text(self.m, at + 0x18, found),
                    fallback=self.m.memory.read(at + 0x30, 8), named=read_set(self.m, at + 0x38, found))

    def state(self):
        r, found = self.m.memory.read, {}
        outcomes = [[id, self.outcome(at, found)] for id, at in read_index(self.m, STATE + V.OUTCOMES, V.OUTCOME_ROW, 0x98, found)]
        questions = [[id, self.question(at, found)] for id, at in
                     read_index(self.m, STATE + V.QUESTIONS, V.QUESTION_ROW, 0x70, found)]
        links = [[k, r(at + 0x10, 8)] for k, at in read_index(self.m, STATE + 0x120, 0x18, 8, found)]
        owned = [[k, r(at + 0x10, 8)] for k, at in read_index(self.m, STATE + 0xD8, 0x18, 8, found)]
        free = read_set(self.m, STATE + 0x290, found)
        books = r(STATE + self.copy["books"], 8)
        prices = [r(books + BOOK_ROW * i + 0x108, 8) for i in range(r(STATE + 0xA0, 8))]
        counters = [r(STATE + at, 8) for at in (0x238, 0x240, 0x250)]
        return dict(paused=r(STATE + V.PAUSED, 1), outcomes=outcomes, questions=questions, associations=links, owned=owned,
                    free=free, counters=counters, prices=prices), found


QUOTES = dict(keys=0x8, kstride=0x8, vals=0x63, vstride=1, len=0x62, edges=0x70, parent=0x0, pidx=0x60, leaf=0x70, internal=0xD0)


def run(image, copy, sc, patches=None, seen=None, reached=None):
    x = Exchange(image, copy, sc, patches)
    m, heap = x.m, x.heap
    steps = []
    _, found = x.state()
    kept = {k: v for k, v in heap.live.items() if k not in found}
    for vote in sc["votes"]:
        m.memory.put_bytes(VOTE, V.vote_bytes(heap, vote, "rows"))
        m.memory.put_bytes(OUT, b"\xEE" * 0x70)
        x.log = []
        if m.run(copy["apply"], {RDI: OUT, RSI: VOTE, RDX: STATE}) != OUT:
            raise Halt("return value is not the reply pointer")
        reply = V.reply(m)
        after, found = x.state()
        if {**kept, **found} != heap.live:
            a, b = heap.live, {**kept, **found}
            raise Halt("live allocations: leaked %s, lost %s" % tuple([(hex(k), x[k], m.memory.bytes_at(k, min(x[k], 40)))
                                                                       for k in sorted(set(x) - set(y))] for x, y in ((a, b), (b, a))))
        steps.append(dict(reply=reply, log=x.log, after=after))
    if seen is not None:
        seen |= m.seen
    if reached is not None:
        reached |= m.real.reached
    return json.dumps(dict({k: v for k, v in sc.items() if k == "name" or k == "votes" or v != BASE.get(k)}, steps=steps),
                      separators=(",", ":"), sort_keys=True)


def copies(image):
    """The served callees of the other two copies are the targets of the calls with the same number in the same callers."""
    def calls(function):
        return [row for row in decode_range(image, *image.exact_fde(function)) if row.op == "call" and row.target]

    out = []
    for label, apply, _, outcome, _, named_at in V.copies(image):
        def target(function, central, site):
            ours, theirs = calls(central), calls(function)
            row = theirs[[row.va for row in ours].index(site)]
            if len(ours) != len(theirs) and row.va - function != site - central:
                raise SystemExit("calls of %#x" % function)
            found = row.target
            image.exact_fde(found)
            return found
        make = target(outcome, 0x2C60F60, 0x2C61424)
        at = {MAKE: make, CREATE: target(make, MAKE, 0x2C5DB01), LINK: target(named_at, 0x2C607E0, 0x2C60D99)}
        at[0x2C219D0] = target(at[LINK], LINK, 0x2C22365)
        ledger = {name: target(at[caller], caller, site) for name, (_, caller, site) in LEDGER.items()}
        # mov rax, [r15 + disp32]
        start = image.offset(make + BOOKS_AT - MAKE)
        code = image.blob[start:start + 7]
        if code[:3] != bytes.fromhex("498b87"):
            raise SystemExit("load of the books")
        out.append(dict(label=label, apply=apply, make=make, ledger=ledger, books=int.from_bytes(code[3:], "little")))
        if label == "central" and (make != MAKE or any(ledger[n] != LEDGER[n][0] for n in LEDGER)):
            raise SystemExit("central callees")
    return out


def table(image, copy, patches=None, reached=None, only=None):
    lines = []
    for sc in SCENARIOS:
        if only and only not in sc["name"]:
            continue
        try:
            lines.append(run(image, copy, sc, patches, reached=reached))
        except Exception as e:  # noqa: BLE001 - listed, and refused by main
            lines.append("halt %s: %s %s" % (sc["name"], type(e).__name__, e))
    return "\n".join(lines) + "\n"


# ---- mutants ---------------------------------------------------------------------------------------------------------
MUTATED = (MAKE, CREATE, LINK, QUESTION, 0x2C60F60, 0x2C5FA80, 0x2C607E0, 0x2706850, 0x3C4AF90, 0x3C07DE0, 0x469F810, 0x3C0BDB0,
           0x3C077A0, 0x46DFE20, 0x3C08A60, 0x3C07BA0, 0x3C09590, 0x3C093D0, 0x3BF4430, 0x2C219D0)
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
        if sc["name"].startswith("many_"):
            continue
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--no-mutants", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    all_copies = copies(image)
    if args.only:
        print(table(image, all_copies[0], only=args.only))
        return
    tables = []
    for c in all_copies:
        reached = set()
        tables.append(table(image, c, reached=reached))
        print("%s: apply %#x, outcome %#x, books %#x, %d callees interpreted" % (
            c["label"], c["apply"], c["make"], c["books"], len(reached)))
        print("  served: " + ", ".join("%s %#x" % x for x in c["ledger"].items()))
    good = tables[0]
    halts = [x for t in tables for x in t.splitlines() if x.startswith("halt")]
    if halts:
        raise SystemExit("\n".join(halts[:20]) + "\n%d halts" % len(halts))
    if any(t != good for t in tables):
        raise SystemExit("the copies differ")
    names = [sc["name"] for sc in SCENARIOS]
    if len(set(names)) != len(names):
        raise SystemExit("a name is used twice")
    print("%d scenarios with %d votes, identical in the three copies" % (len(SCENARIOS), sum(len(s["votes"]) for s in SCENARIOS)))
    if args.write:
        CASES.write_text(good)
    elif CASES.read_text() != good:
        raise SystemExit("cases.jsonl differs from the derived table")
    if not args.no_mutants:
        rows = mutants(image, all_copies[0], good)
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
