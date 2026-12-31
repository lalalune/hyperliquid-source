#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: `outcomeMeta` of node #115 over outcomes, questions and deployers.

Reads the pinned ELF as data and interprets its instructions; nothing of it is executed. Standard library only.

- `voted` states are made by the vote apply step 0x2913750 itself, on the machine of
  RE-010-node115-outcome-registration-ledger: all states of that packet, but with outcomes numbered from 0, and more.
- `settled` states go on with 0x3c05bf0, the step of a settlement that changes the outcomes and questions.
- `laid out` states are written into memory: deployers, scales, and tokens and pairs that no vote leaves.
- For each reply the refresh loop 0x2a6a7e0 resumes in its query, from there to the stored reply: 0x2a6a660,
  0x29780e0, 0x29d3de0, the closure 0x2a389f0 and the projection 0x2b91db0. Then 0x29d2af0, which the request calls,
  takes the stored reply, and the reply selector 0x2f00c30 makes the body.
- 0x420e470, with which other actions ask whether an address is an active deployer, runs on the same deployers.
- Python answers the allocator, memcpy, memcmp, the clock and the sleep of the loop; meta.txt lists each with its calls.
- A reply leaves the bytes of the state as they were.

    python3 -B meta.py            # recompute and compare with states.jsonl, votes.jsonl and meta.txt
    python3 -B meta.py --write    # regenerate the three files
"""
import collections
import hashlib
import importlib.util
import json
import pathlib
import struct
import sys
import types

HERE = pathlib.Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS.parents[1] / "tools"))
sys.path.insert(0, str(ITEMS / "RE-012-i11361-live-vote-and-halt-replies"))
import stand_ins  # noqa: E402
import x86_115 as X  # noqa: E402

LEDGER = ITEMS / "RE-010-node115-outcome-registration-ledger/verify.py"
LEDGER_SHA256 = "2cd4025730bda4620b9a67511ec45fa36d4d77a9d2c86f7135ccd6b5a6247d0a"
MAKING_SHA256 = "8c2b2f8a9b286a3a8cf65145b66073e474547f4428b6447823d2d8d6d61de985"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_ledger():
    """The ledger packet. It pins the packet before it as it was before e55eb21735, which only added three states there."""
    if (sha256(LEDGER), sha256(ITEMS / "RE-010-node115-outcome-registration/verify.py")) != (LEDGER_SHA256, MAKING_SHA256):
        raise SystemExit("an imported harness changed")
    source = LEDGER.read_text()
    module = types.ModuleType("registration_ledger")
    module.__file__ = str(LEDGER)
    pin = source.split('MAKING_SHA256 = "')[1][:64]
    exec(compile(source.replace(pin, MAKING_SHA256), str(LEDGER), "exec"), module.__dict__)
    return module


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ITEMS / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = load_ledger()
Q = load("vote_quorum_weight", "RE-010-node115-vote-quorum-weight/verify.py")        # address sets
G, R, V = L.G, L.R, L.V
T = V.T
STATE, OUT, VOTE, u64 = L.STATE, L.OUT, L.VOTE, G.u64
standalone, named, question = L.standalone, L.named, L.question

LOOP, QUERY, POLL, SCOPE, CLOSURE, PROJECTION = 0x2A6A7E0, 0x2A6A660, 0x29780E0, 0x29D3DE0, 0x2A389F0, 0x2B91DB0
READ, SELECTOR, WRITER = 0x29D2AF0, 0x2F00C30, 0x2EFECB0
SLEEP, SETTLE, CHECK = 0x2A90A50, 0x3C05BF0, 0x420E470
CLOCK_SLOT, CLOCK = 0x64E1248, 0xFEED4000
TAG = 8                                                 # selector index 6 + 2
BODY, BODY_LEN, STATUS = 0x70, 0x78, 0x88               # RE-015-i3921-info-reply-bytes-115
UNWRAP, BOUNDS = 0x1680C10, 0x1680CBF                   # panics: an absent row, an index past the end
NO_TIME = 1_000_000_000
# The deployers: address -> name +0x0, sub-deployers +0x18, count of the day +0x38, time +0x40, active +0x4c.
VENUE = dict(keys=0x378, kstride=0x14, vals=0x0, vstride=0x50, len=0x456, edges=0x458, parent=0x370, pidx=0x454, leaf=0x458,
             internal=0x4B8)
# Permission -> set of addresses.
GRANTS = dict(keys=0x114, kstride=0x1, vals=0x8, vstride=0x18, len=0x112, edges=0x120, parent=0x0, pidx=0x110, leaf=0x120,
              internal=0x180)
FORMS = ("rows", "rows_wrapped", "tree", "tree1")
FAILURES = (X.EvidenceError, X.Halt, X.Panicked, UnicodeDecodeError, SystemExit, KeyError, struct.error)
TAKEN = collections.defaultdict(collections.Counter)    # the stand-ins of the runs without a changed byte
READS = set()                                           # what these runs read of the exchange, by offset


def require(ok, label):
    if not ok:
        raise SystemExit("FAILED: " + label)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Node(L.Ledger):
    """The exchange of the ledger packet, the handler that asks it and the loop that keeps the reply."""

    def __init__(self, image, copy, sc, patches=None):
        super().__init__(image, copy, sc, patches)
        m, mem = self.m, self.m.memory
        self.patched = patches is not None
        mem.statics[CLOCK_SLOT] = CLOCK
        m.slots[CLOCK] = self.clock
        m.calls[SLEEP] = self.sleep
        for target, words in (UNWRAP, "an absent row"), (BOUNDS, "an index past the end"):
            m.calls[target] = m.slots[target] = self.panic(words)
        m.real.stubs.update((SLEEP, UNWRAP, BOUNDS))
        m.step_vector = self.convert(m.step_vector)
        self.handler, self.info, self.future, self.reply, self.out, self.label = (
            self.block(n) for n in (0x1500, 0xD00, 0xB0, 0x100, 0x90, 0x20))
        self.mine = {self.handler, self.info, self.future, self.reply, self.out, self.label}
        self.slot = self.handler + 0xDD8
        # The reply before the first refresh is one without rows. The loop drops it.
        first = self.block(0x60)
        mem.put_bytes(first, struct.pack("<12Q", 1, 1, 0, 8, 0, 0, 8, 0, 0, 8, 0, 0))
        mem.write(self.slot + 0x6B0, 8, first)
        self.replied = {first}                          # the blocks of the stored reply
        for lock in self.slot, self.info + 0x10:
            mem.write(lock + 0x128, 4, NO_TIME)
        mem.write(self.info + 0x10 + 0xB00, 8, STATE)
        if not self.patched:
            stand_ins.watch(m, TAKEN["the votes and settlements"])

    def block(self, size):
        return self.heap.take(size, 0)

    # -- stand-ins ---------------------------------------------------------------------------------------------------
    def clock(self, m):
        m.memory.put_bytes(m.regs[X.RSI], struct.pack("<2Q", 1000, 500))
        m.regs[X.RAX] = 0

    def sleep(self, m):
        """The next pause of the loop, which is not over."""
        require(m.memory.read(m.regs[X.RDI], 8) == bits(10.0), "the loop sleeps ten seconds")
        m.regs[X.RAX] = 1

    @staticmethod
    def panic(words):
        def panic(_):
            raise X.Panicked(words)
        return panic

    def convert(self, step_vector):
        """cvtsi2sd from 32 bits, for the nanoseconds of a duration, which tools/x86_115.py does not have."""
        def step(row, op):
            if op != "cvtsi2sd" or self.m.encoding_rex(row) & 8:
                return step_vector(row, op)
            value = self.m.get(row.b, 4)
            self.m.set_low(row.a[1], X.to_bits(float(value - ((value & 0x80000000) << 1))))
            return None
        return step

    # -- the state ---------------------------------------------------------------------------------------------------
    def lay_out(self, case):
        """Outcomes, questions, deployers and words over an exchange with the tokens and pairs of the case."""
        heap, w, put = self.heap, self.m.memory.write, self.m.memory.put_bytes
        text, form = (lambda data: V.text(heap, data)), case.get("form", "rows")
        rows = []
        for id, name, description, sides, tokens, owner, scale in case.get("outcomes", ()):
            owner = bytes([1]) + bytes.fromhex(owner) if isinstance(owner, str) else bytes([owner]) + b"\x5a" * 20
            rows.append((id, text(sides[0]) + u64(tokens[0]) + text(sides[1]) + u64(tokens[1]) + text(name) + text(description)
                         + u64(scale) + owner + bytes(0x13)))
        G.index_map(self.m, heap, STATE + V.OUTCOMES, rows, V.OUTCOME_ROW, 0x98)
        rows = [(id, text(name) + text(description) + u64(fallback) + b"".join(R.id_set(heap, ids) for ids in sets) + bytes(0x10))
                for id, name, description, fallback, *sets in case.get("questions", ())]
        G.index_map(self.m, heap, STATE + V.QUESTIONS, rows, V.QUESTION_ROW, 0x70)
        owned = {token: row[0] for row in case.get("outcomes", ()) for token in row[4]}
        owned.update(case.get("owned", {}))
        G.index_map(self.m, heap, STATE + 0xD8, [(token, bytes(0x10) + u64(id)) for token, id in owned.items()], 0x18, 8)
        venues = []
        for address, name, active, grants in sorted(case.get("venues", ())):
            sets = [(bytes([kind]), self.address_set(users)) for kind, users in sorted(grants)]
            if not form.startswith("tree"):
                sets = [(kind + b"\x5a" * 7, users) for kind, users in sets]
            value = text(name) + self.header(form, sets, GRANTS, 0x20) + struct.pack("<Q3IB", 3, 0xFD2A29, 1, 2, active) + b"\x5a" * 3
            venues.append((bytes.fromhex(address) + (b"" if form.startswith("tree") else b"\x5a" * 4), value))
        put(STATE + V.VENUES, self.header(form, venues, VENUE, V.VENUE_ROW))
        w(STATE + 0x248, 8, case.get("fs", 0))
        w(STATE + V.PAUSED, 1, case.get("paused", 0))
        for at, value in case.get("words", {}).items():
            w(STATE + at, 8, value)
        for token, pairs in case.get("links", {}).items():
            at = heap.take(8 * len(pairs))
            put(at, b"".join(map(u64, pairs)))
            w(self.token(token) + 0x58, 8, at)
            w(self.token(token) + 0x60, 8, len(pairs))

    def header(self, form, items, layout, row):
        return V.map_bytes(self.heap, form, items, layout, row)

    def address_set(self, users):
        rows = [(bytes.fromhex(user), b"") for user in sorted(users)]
        root, height = T.build_tree(self.heap, rows, Q.SET) if rows else (0, 0)
        return struct.pack("<3Q", root, height, len(rows))

    def vote(self, vote):
        mem = self.m.memory
        mem.put_bytes(VOTE, V.vote_bytes(self.heap, vote, "rows"))
        mem.put_bytes(OUT, b"\xEE" * 0x70)
        require(self.m.run(self.copy["apply"], {X.RDI: OUT, X.RSI: VOTE, X.RDX: STATE}) == OUT, "the reply to a vote")
        return V.reply(self.m)

    def settle(self, id, fraction):
        """0x3c05bf0(out, tracker, outcome, details, fraction), as 0x2c21514 calls it. Its result is not dropped."""
        out, details = self.block(0x1A0), self.block(0x18)
        self.m.memory.put_bytes(details, V.text(self.heap, "details"))
        self.m.xmm[0] = bits(fraction)
        self.m.run(SETTLE, {X.RDI: out, X.RSI: STATE + 0xD8, X.RDX: id, X.RCX: details})
        require(self.m.memory.read(out, 8) != 2, "the outcome is settled")

    def read(self):
        """What the vectors have of the state, in the order of its rows."""
        r, found = self.m.memory.read, {}
        text = lambda at: V.read_text(self.m, at, found)  # noqa: E731
        outcomes, questions = [], []
        for id, at in G.read_index(self.m, STATE + V.OUTCOMES, V.OUTCOME_ROW, 0x98, found):
            kind = r(at + 0x78, 1)
            owner = self.m.memory.bytes_at(at + 0x79, 20).hex() if kind == 1 else kind
            sides, pair = [text(at), text(at + 0x20)], [r(at + 0x18, 8), r(at + 0x38, 8)]
            outcomes.append([id, text(at + 0x40), text(at + 0x58), sides, pair, owner, r(at + 0x70, 8)])
        for id, at in G.read_index(self.m, STATE + V.QUESTIONS, V.QUESTION_ROW, 0x70, found):
            left, settled = (self.id_set(at + o, found) for o in (0x38, 0x50))
            questions.append([id, text(at), text(at + 0x18), r(at + 0x30, 8), left, settled])
        tokens = []
        for i in range(r(STATE + 0xB8, 8)):
            row = self.token(i)
            tokens.append([text(row + 0x30), [r(r(row + 0x58, 8) + 8 * j, 8) for j in range(r(row + 0x60, 8))]])
        pairs = [[r(r(STATE + 0x98, 8) + 0x20 * i + 8 * j, 8) for j in range(2)] for i in range(r(STATE + 0xA0, 8))]
        owned = [[token, r(at + 0x10, 8)] for token, at in G.read_index(self.m, STATE + 0xD8, 0x18, 8, found)]
        return dict(outcomes=outcomes, questions=questions, tokens=tokens, pairs=pairs, owned=owned,
                    next_outcome=r(STATE + 0x238, 8), paused=r(STATE + V.PAUSED, 1), fs=r(STATE + 0x248, 8))

    def question(self, at, found):
        """For an event of a question that has settled outcomes."""
        texts = [V.read_text(self.m, at + o, found) for o in (0, 0x18)]
        return dict(texts=texts, sets=[self.id_set(at + o, found) for o in (0x38, 0x50)])

    def id_set(self, at, found):
        """A new question leaves the height of its second set unwritten."""
        return G.read_set(self.m, at, found) if self.m.memory.read(at, 8) else []

    # -- the reply ---------------------------------------------------------------------------------------------------
    def interpret(self, entry, args, reached, name="the replies"):
        """One call of the handler, with a note of the stand-ins and of what a reply reads of the exchange."""
        m, mem = self.m, self.m.memory
        calls, slots, seen, whole = m.calls, m.slots, m.seen, mem.bytes_at

        def noted(at, count):
            if name == "the replies" and STATE <= at < STATE + 0x5900 + self.shift:
                READS.update(range((at - STATE) & ~7, at - STATE + count, 8))
            return whole(at, count)
        m.seen = set()
        if not self.patched:
            m.calls, m.slots, mem.bytes_at = dict(calls), dict(slots), noted
            stand_ins.watch(m, TAKEN[name])
        try:
            value = m.run(entry, args)
            require(self.patched or reached <= m.seen, "the functions of the chain are interpreted")
            return value
        finally:
            m.calls, m.slots, m.seen, mem.bytes_at = calls, slots, seen, whole

    def refresh(self):
        """The loop from state 4, before the first poll of the query, to its next pause."""
        mem, live = self.m.memory, self.heap.live
        kept = {at: mem.bytes_at(at, size) for at, size in live.items() if at not in self.replied | self.mine}
        exchange = mem.bytes_at(STATE, 0x5900 + self.shift)
        words = self.handler, self.info, 4, self.slot, self.future + 8, 0
        mem.put_bytes(self.future, struct.pack("<2QB7x2QB", *words) + bytes(0x77))
        reached = {QUERY, POLL, SCOPE, CLOSURE, PROJECTION}
        require(self.interpret(LOOP, {X.RDI: self.future, X.RSI: 0x1234}, reached) & 0xFF == 1, "the loop goes on")
        require(all(at in live and mem.bytes_at(at, len(data)) == data for at, data in kept.items())
                and mem.bytes_at(STATE, len(exchange)) == exchange, "the state is as it was")
        require(mem.read(self.slot + 0x6A8, 8) == mem.read(self.info + 0x10 + 0x6A8, 8) == 0, "both locks are released")
        require(not self.replied & set(live), "the reply before is dropped")
        self.replied = set(live) - set(kept) - self.mine

    def request(self):
        """Status and body of a request, from the stored reply."""
        mem, live = self.m.memory, self.heap.live
        stored, before = mem.read(self.slot + 0x6B0, 8), set(live)
        mem.put_bytes(self.label, struct.pack("<3Q", 0, 0x601891, 0x11))
        args = {X.RDI: self.slot + 0x130, X.RSI: self.slot, X.RDX: self.label, X.RCX: 0, X.R8: 0x6441EB8}
        got = self.interpret(READ, args, set())
        require(got == stored and mem.read(stored, 8) == 2, "the request shares the stored reply")
        mem.put_bytes(self.reply, struct.pack("<2Q", TAG, got) + bytes(0x80))
        require(self.interpret(SELECTOR, {X.RDI: self.out, X.RSI: self.reply}, {WRITER}) == self.out, "selector")
        require(mem.read(stored, 8) == 1 and before <= set(live), "the request gives its share back")
        body = mem.bytes_at(mem.read(self.out + BODY, 8), mem.read(self.out + BODY_LEN, 8)).decode()
        for at in set(live) - before:                   # the response, which nobody sends
            del live[at]
        return mem.read(self.out + STATUS, 2), body

    def active(self, users):
        """Those that 0x420e470(out, user, exchange + 0xd8) takes as active deployers, as 0x2c58ddf and 0x2c76cc2 call it."""
        out, key, found = self.block(0x18), self.block(0x18), []
        for user in sorted(users):
            self.m.memory.put_bytes(key, bytes.fromhex(user))
            self.interpret(CHECK, {X.RDI: out, X.RSI: key, X.RDX: STATE + 0xD8}, set(), "the check of a deployer")
            tag = self.m.memory.read(out, 2)
            require(tag in (0x1A2, 0x191), "the check takes or refuses a deployer")
            found += [user] if tag == 0x1A2 else []
        return found

    def ask(self):
        self.refresh()
        status, body = self.request()
        require(status == 200, "status")
        return body


# ---------------------------------------------------------------- cases

A, B, C, D = (("%02x" % i) * 20 for i in (0x11, 0x22, 0x33, 0x44))
SPECS = L.BASE["specs"]
ESC = 'a"\\\n\u00e9\u0001'
HALF, MINUS_ZERO = bits(0.5), 1 << 63


def outcome(i, id=None, name=None, owner=0, scale=0, sides=("Yes", "No"), text="d", tokens=None):
    """Outcome number i, with the tokens 4 + 2i and 5 + 2i."""
    id, name = i if id is None else id, "n%d" % i if name is None else name
    return [id, name, text, list(sides), tokens or [4 + 2 * i, 5 + 2 * i], owner, scale]


def market(count, quotes=None, names=None):
    """The specs and pairs of `count` outcomes. `quotes` has the quote tokens of the pairs of a token, 0 if it is not named."""
    specs = [[(names or {}).get(i, name), size, wei] for i, (name, size, wei) in enumerate(SPECS)]
    specs += [["o%d" % (4 + i), 0, 5] for i in range(2 * count)]
    links = [(4 + i, (quotes or {}).get(4 + i, [0])) for i in range(2 * count)]
    return dict(specs=specs, pairs=[[1, 0]] + [[token, quote] for token, those in links for quote in those])


CASES = []                                              # (name, forms, steps of a case)


def laid(name, count, forms=("rows",), quotes=None, names=None, **case):
    ids = [row[0] for row in case.get("outcomes", ())]
    ids += [id for _, _, _, fallback, left, settled in case.get("questions", ()) for id in (fallback, *left, *settled)]
    CASES.append((name, forms, [], dict(market(count, quotes, names), **{"next_outcome": max(ids, default=-1) + 1, **case})))


def voted(name, *steps, **changes):
    CASES.append((name, ("rows",), list(steps), dict(L.BASE, **{"next_outcome": 0, "next_question": 0, **changes})))


def settle(id, fraction=0.0):
    return {"settle": [id, fraction]}


def cases():
    three = [outcome(i) for i in range(3)]
    laid("nothing", 0, FORMS[::2])
    laid("one outcome", 1, outcomes=three[:1])
    laid("three outcomes", 3, outcomes=three)
    laid("rows out of the order of their numbers", 3, outcomes=[outcome(0, 7), outcome(1, 2), outcome(2, 9)],
         questions=[[5, "q5", "", 7, [2], []], [1, "q1", "", 9, [], []]])
    laid("texts", 2, outcomes=[outcome(0, name=ESC, text=ESC, sides=(ESC, "")), outcome(1, name="", text="", sides=("", ESC))],
         questions=[[0, ESC, ESC, 0, [1], []], [1, "", "", 1, [], []]])
    many = list(range(1, 31))
    laid("a question", 3, outcomes=three, questions=[[0, "q", "about", 0, [1, 2], []]])
    laid("a question with settled outcomes", 2, outcomes=three[:2], questions=[[0, "q", "about", 0, [1], [2, 3]]])
    laid("a question with settled outcomes only", 1, outcomes=three[:1], questions=[[0, "q", "about", 0, [], [1, 2]]])
    laid("a question with only its fallback", 1, outcomes=three[:1], questions=[[0, "q", "about", 0, [], []]])
    laid("sets of two tree levels", 1, outcomes=three[:1], questions=[[0, "q", "", 0, many[::2], many[1::2]]])
    laid("a question whose outcomes are gone", 0, questions=[[3, "q", "about", 77, [78, 79], [76]]])

    # Outcomes that are not in the list. The first row that is has its own code.
    for name, one, two in (("no pair", [], [0]), ("two pairs", [0, 0], [0]), ("another quote token", [1], [0])):
        for at in range(3):
            laid("%s, side one of outcome %d" % (name, at), 3, outcomes=three, quotes={4 + 2 * at: one, 5 + 2 * at: two},
                 questions=[[0, "q", "about", 0, [1, 2], []]])
        laid("%s, side two" % name, 3, outcomes=three, quotes={6: two, 7: one})
    laid("no pairs at all", 2, outcomes=three[:2], quotes={i: [] for i in range(4, 8)})
    laid("two pairs of both sides", 1, outcomes=three[:1], quotes={4: [0, 1], 5: [0, 1]})
    laid("a token past the last", 1, outcomes=[outcome(0, tokens=[4, 99])])
    laid("a pair past the last", 1, outcomes=three[:1], links={5: [99]})

    names = {0: "ABC", 1: ESC, 2: ""}
    laid("quote tokens", 4, outcomes=[outcome(i) for i in range(4)], names=names,
         quotes={4: [0], 5: [0], 6: [1], 7: [1], 8: [2], 9: [2], 10: [3], 11: [3]})
    laid("a quote token of an outcome", 4, outcomes=[outcome(i, 10 + i) for i in range(4)],
         quotes={4: [0], 5: [0], 6: [4], 7: [4], 8: [7], 9: [7], 10: [5], 11: [5]})
    laid("a quote token of an outcome that is gone", 2, outcomes=[outcome(1)], owned={4: 0, 5: 0}, quotes={6: [4], 7: [4]})
    laid("a quote token of an outcome with other tokens", 2, outcomes=[outcome(1)], owned={4: 1}, quotes={6: [4], 7: [4]})

    grants = [[0, [A]], [1, []], [2, [C, B, A]], [3, [D]], [4, [A, D]]]
    venues = [[B, "bbb", 1, grants], [A, "aa", 1, []], [C, "cc", 0, grants[2:4]]]
    owners = [outcome(i, owner=owner) for i, owner in enumerate((A, 0, D, B, 2, C))]
    laid("owners", 6, FORMS, outcomes=owners, venues=venues)
    laid("a deployer without an outcome", 1, FORMS, outcomes=three[:1], venues=venues[:1])
    laid("deployers without outcomes", 0, FORMS, venues=venues)
    laid("a deactivated deployer", 0, FORMS, venues=venues[2:])
    laid("fifteen deployers", 1, FORMS, outcomes=[outcome(0, owner="%02x" % 0x47 * 20)],
         venues=[["%02x" % (0x40 + i) * 20, "v%s" % "abcdefghijklmno"[i], int(i % 3 != 1), grants[:i % 6]] for i in range(15)])
    laid("deployers of outcomes, but no rows", 2, outcomes=owners[:2])

    numbers = (0.5, 1.0, 2.0, 0.1, 1 / 3, 1e-8, 1e-9, 5e-324, -0.25, 1e16, 123456789.125, 0.30000000000000004)
    scales = [0, MINUS_ZERO, *map(bits, numbers)]
    laid("scales of outcomes", len(scales), outcomes=[outcome(i, scale=scale) for i, scale in enumerate(scales)])
    for i, scale in enumerate(scales):
        laid("fee scale %d" % i, 0, fs=scale)
    laid("both scales", 1, outcomes=[outcome(0, scale=HALF)], fs=bits(2.0))
    laid("paused", 3, outcomes=three, questions=[[0, "q", "about", 0, [1, 2], []]], paused=1)
    laid("other words", 3, outcomes=three, questions=[[0, "q", "about", 0, [1, 2], []]],
         words={at: 90 + i for i, at in enumerate((0x238, 0x240, 0x250, 0x258, 0x260, 0x268, 0x270, 0x278, 0x280, 0x288))})

    # The votes and settlements of #115. A child or fallback has the sides Yes and No.
    children = (("Alice", "a"), ("Bob", "b"), ("Carol", ESC))
    voted("the votes of the blocks in hl-node",
          question(name="Who wins?", description="by 2027", fallback=("Other", "f"), children=children[:2]),
          standalone(name="BTC above 100k?", description="at noon", sides=("Up", "Down")),
          named(question=0, name="Carol", description="c", sides=("Yes", "No")),
          {"outcome": [1, "new"]}, {"question": [0, ""]}, question(name="Another?", description=ESC, children=()),
          standalone(quote=1, name="refused"))
    voted("a question loses its outcomes", question(children=children), standalone(name="alone"), named(question=0, name="Dave"),
          settle(2), settle(1), named(question=0, name="Eve"), settle(3), settle(6), settle(5, 1.0), settle(0))
    voted("the last row takes the place of a settled one", *(standalone(name="n%d" % i) for i in range(5)),
          settle(1, 0.5), settle(3, 1.0), standalone(name="n5"), settle(5), settle(0), settle(4), settle(2))
    voted("the last question takes the place of a settled one",
          *(question(name="q%d" % i, children=children[:i % 2]) for i in range(4)), settle(0), settle(3), settle(5), settle(4))
    voted("fourteen outcomes", question(children=[["c%d" % i, ""] for i in range(12)]), standalone(name="alone"), settle(5), settle(1))


def answers(image, copy, patches=None, only=None, found=None):
    """(case, form, step, state, body) of every state. `found` also has those before a run that fails."""
    found = [] if found is None else found
    for name, forms, steps, case in CASES:
        for form in forms:
            if only not in (None, name):
                continue
            node = Node(image, copy, dict(L.BASE, name=name, votes=[], **{k: case[k] for k in case if k in L.BASE}), patches)
            if not steps:
                node.lay_out(dict(case, form=form))
            more = {k: case[k] for k in ("venues",) if k in case}
            for i, step in enumerate([None, *steps]):
                row = {}
                if step and "settle" in step:
                    node.settle(*step["settle"])
                    row = dict(step=step)
                elif step:
                    row = dict(step=step, reply=node.vote(step))
                if step:
                    require(node.request()[1] == found[-1][4], "a request before the next refresh gets the reply before")
                if more:
                    row["active"] = node.active({A, B, C, D, *(venue[0] for venue in case["venues"])})
                state = None if node.patched else dict(node.read(), **more)
                try:
                    body = node.ask()
                except X.Panicked as panic:
                    body = None
                    row["panic"] = str(panic)
                found.append((name, form, row, state, body))
    return found


def ledger_states(image, copy):
    """The bodies of the states of the ledger packet after each vote."""
    found = {}
    for sc in L.SCENARIOS:
        node, bodies = Node(image, copy, dict(sc, next_outcome=0)), []
        for vote in sc["votes"]:
            if "give" in vote:
                node.give(*vote["give"])
                continue
            node.vote(vote)
            bodies.append(node.ask())
        found[sc["name"]] = bodies
    return found


def model(state):
    """What the reply says about a state, with its scales as numbers."""
    tokens, rows = state["tokens"], {row[0]: row for row in state["outcomes"]}
    owned, venues = dict(state["owned"]), {row[0]: row for row in state.get("venues", ())}

    def quote(token):
        pairs = tokens[token][1]
        return state["pairs"][pairs[0]][1] if len(pairs) == 1 else None

    def name(token):
        sides = rows.get(owned.get(token), [None] * 5)[4] or []
        if token in sides:
            return "+%d" % (10 * owned[token] + sides.index(token))
        return "USDC" if token == 0 else tokens[token][0]

    def scale(key, word):
        return {key: round(struct.unpack("<d", struct.pack("<Q", word))[0], 10)} if word else {}
    out = dict(outcomes=[], questions=[], deployers=[], **scale("feeScale", state["fs"]))
    for id, title, text, sides, (one, two), owner, word in state["outcomes"]:
        if quote(one) is None or quote(one) != quote(two):
            continue
        row = dict(outcome=id, name=title, description=text, sideSpecs=[{"name": side} for side in sides],
                   quoteToken=name(quote(one)))
        if owner in venues:
            row["venue"] = venues[owner][1]
        out["outcomes"].append(dict(row, **scale("deployerFeeScale", word)))
    for id, title, text, fallback, left, settled in state["questions"]:
        out["questions"].append(dict(question=id, name=title, description=text, fallbackOutcome=fallback, namedOutcomes=left,
                                     settledNamedOutcomes=settled))
    for address, title, active, grants in sorted(venues.values()):
        names = ("registerAndAssociateNamedOutcomeFromTemplate", "registerQuestionFromTemplate",
                 "registerStandaloneOutcomeFromTemplate", "settleOutcome", "settleQuestion")
        row = dict(deployer="0x" + address, venue=title, **({} if active else {"deactivated": True}))
        row["subDeployers"] = [[names[kind], ["0x" + user for user in sorted(users)]] for kind, users in grants]
        out["deployers"].append(row)
    return out


def numbers(reply):
    """The reply with its scales as numbers. Their texts are in the vectors."""
    reply = json.loads(reply)
    for row, key in [(reply, "feeScale")] + [(row, "deployerFeeScale") for row in reply["outcomes"]]:
        if key in row:
            row[key] = float(row[key])
    return reply


# One changed byte each, and the cases that must notice it: (address, byte, name, first words of the cases).
CONTROLS = [
    (0x46DFACD + 5, 0x02, "side one must have two pairs", "two pairs, side one"),
    (0x46DFB0D + 5, 0x02, "side two must have two pairs", "two pairs, side two"),
    (0x2C80ADA + 1, 0x84, "outcomes with one quote token are left out", "another quote token"),
    (0x2371F26, 0x74, "later rows: those left out are the ones listed", "no pair"),
    (0x2C80B88 + 3, 0x02, "a deployer is the owner of kind 2", "owners"),
    (0x2C80B18 + 5, 0x60, "another word as the scale of an outcome", "scales of outcomes"),
    (0x421B368, 0x75, "token 0 has its own name, and the others are USDC", "quote tokens"),
    (0x421B311 + 1, 0x0B, "the name of a side counts by eleven", "a quote token of an outcome"),
    (0x229B5BF + 3, 0x70, "the question as its fallback", "rows out of the order"),
    (0x229B5CA + 3, 0x50, "the settled outcomes as the named ones", "a question with settled outcomes"),
    (0x229B631 + 3, 0x38, "the named outcomes as the settled ones", "a question with settled outcomes"),
    (0x2B91F31 + 5, 0x38, "the number of the next outcome as the fee scale", "other words"),
    (0x2375187 + 2, 0x00, "first deployer: an active one is deactivated", "a deployer without an outcome"),
    (0x237559B + 3, 0x00, "later deployers: an active one is deactivated", "fifteen deployers"),
    (0x420E615 + 3, 0x4D, "a deactivated deployer is taken as active", "a deactivated deployer"),
    (0x3C0667F + 3, 0x38, "a settled outcome goes back to the named ones", "a question loses its outcomes"),
    (0x3ED4189 + 1, 0x98, "the last row moves without its number", "the last row takes the place"),
]
# Bytes of the target that the README names.
ANCHORS = [
    (0x2976327, "488b7f08488db7d80d0000", "the request takes the stored reply at +0xdd8 of the handler"),
    (0x2976368, "e883c70500", "with 0x29d2af0"),
    (0x2A6A9BA, "48b80000000000002440", "the loop sleeps 10.0 seconds, then asks again"),
    (0x2AED9D1, None, "one start of the handler asks before the loop, with 0x2a6a660"),
    (0x2CB8FF4, None, "the other start does, with 0x2978090"),
    (0x2C21514, "ff158e658c03", "a settlement calls 0x3c05bf0, slot 0x64e7aa8"),
]
CALLED = {0x2B91DB0: "the projection", 0x4716070: "the removal of an outcome", 0x3ED3FD0: "its swap with the last row",
          0x47161B0: "the removal of a question", 0x2A6A660: "the query", 0x2978090: "the box of the query",
          CHECK: "the check of a deployer"}


def direct_calls(image):
    """Every `call rel32` in .text to one of these functions."""
    text = image.named[".text"]
    code = bytes(image.blob[text["offset"]:text["offset"] + text["size"]])
    found, at = collections.defaultdict(list), code.find(0xE8)
    while at >= 0:
        target = text["address"] + at + 5 + int.from_bytes(code[at + 1:at + 5], "little", signed=True)
        if target in CALLED:
            found[target].append(text["address"] + at)
        at = code.find(0xE8, at + 1)
    return found


def lines_of(rows):
    return "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows)


def main():
    image = X.load_image()
    copy = G.copies(image)[0]
    cases()
    require(len({case[0] for case in CASES}) == len(CASES), "each name once")
    lines = ["Linux x86-64 node #115 " + X.SHA256]
    calls = direct_calls(image)
    for at, code, words in ANCHORS:
        if code is not None:
            code = bytes.fromhex(code)
            require(bytes(image.blob[image.offset(at):image.offset(at) + len(code)]) == code, words)
        else:
            require(any(at in found for found in calls.values()), words)
        lines.append("%#x: %s" % (at, words))
    require(image.relative()[0x64E7AA8] == SETTLE, "the slot of the settlement")
    for target, words in CALLED.items():
        lines.append("direct calls of %#x, %s: %s" % (target, words, ", ".join(map(hex, calls[target]))))

    states = []
    good = answers(image, copy)
    for name, form, row, state, body in good:
        if body is not None:
            require(numbers(body) == model(state), "%s, %s: the model" % (name, form))
        venues = [address for address, _, active, _ in sorted(state.get("venues", ())) if active]
        require(row.get("active", []) == venues, "%s, %s: the active deployers" % (name, form))
        new = dict(case=name, forms=[form], **row, state=state, body=body)
        same = [old for old in states if old["case"] == name and form != old["forms"][0]]
        if same:
            require(len(same) == 1 and dict(same[0], forms=0) == dict(new, forms=0), "%s: %s as another form" % (name, form))
            same[0]["forms"].append(form)
        else:
            states.append(new)
    for name in dict.fromkeys(case[0] for case in CASES):
        rows = [row for row in states if row["case"] == name]
        last = rows[-1]
        counts = (len(last["state"].get(key, ())) for key in ("outcomes", "questions", "venues"))
        lines.append("%s (%s): %d states, the last with %d outcomes, %d questions and %d deployers: %s" % (
            name, ", ".join(last["forms"]), len(rows), *counts,
            "%d bytes" % len(last["body"]) if last["body"] else "panics, " + last["panic"]))
    votes = ledger_states(image, copy)
    bodies = list(dict.fromkeys(body for row in votes.values() for body in row))
    lines.append("the states of the ledger packet: %d cases with %d votes, %d different replies" % (
        len(votes), sum(map(len, votes.values())), len(bodies)))
    votes = [dict(bodies=bodies)] + [dict(case=name, replies=[bodies.index(body) for body in row]) for name, row in votes.items()]
    lines.append("read of the exchange by the replies: " + ", ".join("+%#x" % at for at in sorted(READS)))
    require(not READS & {*range(0x238, 0x248, 8), *range(0x250, 0x2B0, 8)}, "neither the counters nor the pause is read")
    lines += ["stand-ins of %s: %s" % (name, stand_ins.words(taken)) for name, taken in sorted(TAKEN.items())]
    for at, value, name, word in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        chosen = [case for case in dict.fromkeys(case[0] for case in CASES) if case.startswith(word)]
        changed = failed = total = 0
        for case in chosen:
            want, got = [row for row in good if row[0] == case], []
            total += len(want)
            try:
                answers(image, copy, {at: value}, case, got)
            except FAILURES:
                failed += 1
            changed += sum((a[2].get("active"), a[4]) != (b[2].get("active"), b[4]) for a, b in zip(got, want))
        require(changed, "rejected: " + name)
        lines.append("control %#x=%#x, %s: of %d replies of %d cases %d differ, %d cases fail" % (
            at, value, name, total, len(chosen), changed, failed))
    files = {"states.jsonl": lines_of(states), "votes.jsonl": lines_of(votes), "meta.txt": "\n".join(lines) + "\n"}
    for name, content in files.items():
        if "--write" in sys.argv[1:]:
            (HERE / name).write_text(content)
        require((HERE / name).read_text() == content, name + " differs")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
