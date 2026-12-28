#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: `validatorL1Votes` and `outcomeTemplates` of node #115 over trackers and tables with rows.

Reads the pinned ELF as data and interprets its instructions; nothing of it is executed.

- `voted` trackers are made by the tracker 0x3691520 itself (search and insert 0x3cc87b0, key order 0x452b0a0,
  vote add 0x3f0e460), one call per vote, with the stand-ins of RE-010-node115-vote-tracker-record for the
  active signers and the weights. The rows are read back in the order of the map.
- `laid out` trackers are written into memory in key order: states that no vote gives, and every form of the
  maps.
- The closure 0x2a59830 of the request runs from its entry to its return on both, with the reader 0x2666fe0, the
  collector 0x2360db0 and the stable sort. So does 0x2a588d0 of `outcomeTemplates`. The reply selector 0x2f00c30
  makes the body.
- Python answers the allocator, memcpy, memcmp and the clock, and releases the read lock (`lock xadd`). votes.txt
  lists each with its calls.
- After each reply all that the reader copied must be freed, and the state must have the same bytes.
- The forms that a case has (of ring, wrapped ring, tree of one node, tree of several) must give the same reply.

    python3 -B votes.py            # recompute and compare with votes.jsonl, templates.jsonl and votes.txt
    python3 -B votes.py --write    # regenerate the three files
"""
import collections
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import stand_ins  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load("outcome_and_star", "RE-012-i11361-outcome-and-star-replies/verify.py")     # lock release, templates closure
O = load("vote_outcome", "RE-015-i3921-validator-l1-vote-outcome-115/replay.py")     # the voted actions
K = load("vote_tracker_record", "RE-010-node115-vote-tracker-record/verify.py")      # maps, dates, the tracker call
Q = load("vote_quorum_weight", "RE-010-node115-vote-quorum-weight/verify.py")        # address sets
X, T, R, require = S.X, S.T, S.R, S.require

VOTES, READER, COLLECT, SORT, DRIFT = 0x2A59830, 0x2666FE0, 0x2360DB0, 0x26D1EC0, 0x4F3FC50
TEMPLATES, STEP = 0x2A588D0, 0x2EE44B0
VOTES_TAG, TEMPLATES_TAG = 0x23, 0x36                   # selector index + 2
TRACKER_AT, TEMPLATES_AT, STATE_AT = 0x4BC8, 0x1F8, 0x4D00
# The round map (value +0x18) and the records of a round have the unit as key.
ROUNDS = dict(keys=0x8, kstride=0, vals=0x8, vstride=0x28, len=0x1C2, edges=0x1C8, parent=0x0, pidx=0x1C0, leaf=0x1C8,
              internal=0x228)
RECORDS = dict(keys=0x0, kstride=0, vals=0x0, vstride=0x40, len=0x2CA, edges=0x2D0, parent=0x2C0, pidx=0x2C8,
               leaf=0x2D0, internal=0x330)
# RE-010-node115-l1-vote-outcome: templates by id.
TEMPLATE_MAP = dict(keys=0x588, kstride=0x18, vals=0x0, vstride=0x80, len=0x692, edges=0x698, parent=0x580, pidx=0x690,
                    leaf=0x698, internal=0x6F8)
FORMS = ("rows", "rows_wrapped", "tree", "tree1")
EPOCH = 719_163
LOCKS = (0x2A59B7D, 0x2A58C40, 0x2A58FF4)               # lock xadd [rdi], rax: the release of the read lock
TAKEN = collections.defaultdict(collections.Counter)    # the stand-ins of the runs without a changed byte
FAILURES = (X.EvidenceError, X.Halt, X.Panicked, R.Fail, O.RB.Fail, UnicodeDecodeError, SystemExit)


def user(i):
    return bytes([i]) * 20


A, B, C, D = (user(i) for i in (0x11, 0x22, 0x33, 0x44))
ESC = 'a"\\\n\u00e9'.encode()


# ---------------------------------------------------------------- keys of the tracker, in two notations
# A key is ("D", coin), ("Q", user, on), ("C", name, user), ("P", dex, on), ("G", coin, on),
# ("E", token, four users) or ("O", an operation of RE-015-i3921-validator-l1-vote-outcome-115).

def action(key):
    """The notation of the action builder."""
    kind, *f = key
    if kind == "O":
        return (5, f[0])
    hexed = [x.hex() if isinstance(x, bytes) and len(x) == 20 else x for x in f]
    return ("DQCPG-E".index(kind), *hexed)


def text(data):
    return list(data)


def pair(a, b):
    return [text(a), text(b)]


def args(f):
    return dict(quote_token=f[0], name_and_description=pair(*f[1:3]), side_names=pair(*f[3:5]))


def settlement(f):
    outcome, fraction, details, *texts = f
    return dict(outcome=outcome, settle_fraction=text(fraction), details=text(details),
                name_and_description=pair(*texts[:2]), side_names=pair(*texts[2:]))


def template(t):
    ident, role, name, description, _, hints = t
    roles = [lambda: {"StandaloneOutcome": pair(*role[1:])}, lambda: "Question", lambda: {"QuestionOutcome": text(role[1])}]
    return dict(id=text(ident), role=roles[role[0]](), name_and_description=pair(name, description),
                keyword_to_hint=[[text(k), hint] for k, hint in hints])


def instance(t):
    return dict(id=text(t[0]), keyword_to_value=[pair(*row) for row in t[-1]])


def priced(t):
    return dict(instance(t), deployer_fee_scale=text(t[1]))


def operation(op):
    """The fields of `OutcomeKey` in Rust, texts as bytes."""
    kind, *f = op
    if kind == 0:
        return {"RegisterTokensAndStandaloneOutcome": args(f)}
    if kind == 1:
        return {"RegisterTokensAndQuestion": dict(
            quote_token=f[0], question_name_and_description=pair(*f[1:3]), fallback_name_and_description=pair(*f[3:5]),
            named_outcomes=[pair(*row) for row in f[5]])}
    if kind == 2:
        return {"SettleOutcome": settlement(f[0])}
    if kind == 3:
        return {"SettleQuestion2": dict(question=f[0], outcome_settlements=[settlement(row) for row in f[3]],
                                        name_and_description=pair(*f[1:3]))}
    if kind == 4:
        return {"ChangeOutcomeDescription": dict(outcome=f[0], description=text(f[1]))}
    if kind == 5:
        return {"RegisterAndAssociateNamedOutcome": dict(question=f[0], args=args(f[1:]))}
    if kind == 6:
        return {"ChangeQuestionDescription": dict(question=f[0], description=text(f[1]))}
    if kind == 7:
        return {"RegisterTemplate": template(f[0])}
    if kind == 8:
        return {"RegisterTemplateGroup": dict(question_template=template(f[0]),
                                              named_outcome_templates=[template(t) for t in f[1]])}
    if kind == 9:
        return {"RegisterStandaloneOutcomeFromTemplate": priced(f[0])}
    if kind == 10:
        return {"RegisterQuestionFromTemplate": dict(question_template_instance=priced(f[0]),
                                                     named_outcome_template_instances=[instance(t) for t in f[1]])}
    if kind == 11:
        return {"RegisterAndAssociateNamedOutcomeFromTemplate": dict(question=f[0],
                                                                     named_outcome_template_instance=instance(f[1]))}
    return {"SetSubDeployers": [dict(variant=v, user=text(bytes.fromhex(u)), allowed=bool(on)) for v, u, on in f[0]]}


def plain(key):
    """The notation of the vectors."""
    if key[0] == "O":
        return ["O", operation(key[1])]
    return [x.hex() if isinstance(x, bytes) and len(x) == 20 else x.decode() if isinstance(x, bytes) else x for x in key]


TREE, RING = O.TREE, O.RING
SIDES, QUESTION, CHILD = (0, b"Yes", b"No"), (1,), (2, b"q")
HINTS = [(b"k%d" % i, i) for i in range(7)]             # one of each hint
WIDE = [(b"w%02d" % i, i % 7) for i in range(13)]
T_SIDES = (b"price", SIDES, b"{k0} above {k5}", b"at {k1}, by the oracle", RING(9, 5), HINTS)
T_QUESTION = (b"q", QUESTION, b"Who wins {w00}?", b"", TREE, WIDE)
T_CHILD = (b"child", CHILD, ESC, b"\x00", RING(0, 0), [])
VALUES = [(b"coin", b"BTC"), (b"px", b"100000"), (b"when", ESC)]
OPERATIONS = [
    (0, 0, b"BTC above 100k?", b"resolves YES if ...", b"Yes", b"No"),
    (1, 2**64 - 1, b"Who wins?", b"q", b"Other", b"f", [(b"Alice", b"a"), (b"Bob", b"")]),
    (2, (9, b"0.5", b"resolved", b"BTC>100k", b"by 2027", b"Yes", b"No")),
    (4, 7, b"new"),
    (5, 3, 1, b"Outcome", ESC, b"Up", b"Down"),
    (6, 2**64 - 1, b""),
    (7, T_SIDES),
    (8, T_QUESTION, [T_CHILD, T_SIDES]),
    (9, (b"price", b"1.5", RING(4, 2), VALUES)),
    (10, (b"q", b"0.1", TREE, VALUES), [(b"child", RING(3, 0), VALUES), (b"", TREE, [])]),
    (11, 7, (b"child", RING(5, 4), VALUES)),
    (12, [(v, user(0x60 + v).hex(), v % 2) for v in range(5)]),
]
SETTLE_QUESTION = (3, 5, b"q", b"d", [(3, b"1", b"", b"", b"", b"", b""), (9, b"0.5", b"resolved", b"n", b"d", b"Y", b"N")])
EVERY = [("D", b"BTC"), ("Q", A, 1), ("C", b"ABC", B), ("P", b"xyz", 1), ("G", b"xyz:A", 0),
         *(("O", op) for op in OPERATIONS), ("E", 0, A, B, C, D)]


def by_map(kind, form):
    """Instances with one id that differ only in the keyword map."""
    maps = [[], [(b"a", b"1")], [(b"a", b"1"), (b"b", b"0")], [(b"a", b"1"), (b"b", b"2")], [(b"a", b"10")],
            [(b"a", b"2")], [(b"aa", b"0")], [(b"b", b"")]]
    build = {9: lambda shape, m: (9, (b"t", b"1", shape, m)), 10: lambda shape, m: (10, (b"t", b"1", shape, m), []),
             11: lambda shape, m: (11, 1, (b"t", shape, m))}[kind]
    return [("O", build(TREE if form == "voted tree" else RING(len(m) + 1, min(1, len(m))), m)) for m in maps]


# ---------------------------------------------------------------- the state

class Take:
    """The heap that K.put_map and K.build_tree write to."""

    def __init__(self, run):
        self.m, self.heap = run.m, run.heap

    def take(self, size, fill=0x5A):
        at = self.heap.take(size)
        self.m.memory.put_bytes(at, bytes([fill]) * size)
        return at


def time_words(when):
    days, secs, nanos = when
    lo, hi = -262_200, 262_200                          # (year, ordinal) of a day number
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if K.days_from_ce(mid, 1) <= days else (lo, mid - 1)
    return struct.pack("<3I", K.ymdf(lo, days - K.days_from_ce(lo, 1) + 1), secs, nanos)


class World:
    def __init__(self, image, patches=None):
        self.patched = patches is not None
        self.run = S.make_run_with_xadd(image, {at: (S.XADD_RDI, X.RDI) for at in LOCKS}, patches)
        self.m, self.mem, self.heap = self.run.m, self.run.m.memory, Take(self.run)
        self.m.step_limit = 20_000_000
        self.b = R.Builder(self.m, self.run.heap)
        stub = 0xFEED5000
        self.mem.statics[K.IMPORTS["memcmp"]] = stub
        self.m.slots[stub] = self.memcmp
        self.state = self.heap.take(STATE_AT, 0)
        self.mem.put_bytes(T.STATE, b"\0" * 0xC00)
        self.mem.write(T.STATE + 0xB00, 8, self.state)
        self.mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)

    def memcmp(self, m):
        a, b = (m.memory.bytes_at(m.regs[r], m.regs[X.RDX]) if m.regs[X.RDX] else b"" for r in (X.RDI, X.RSI))
        m.regs[X.RAX] = ((a > b) - (a < b)) & 0xFFFFFFFF

    def block(self, size, fill=0):
        return self.heap.take(size, fill)

    def key(self, key):
        at = self.block(K.KEY)
        O.RB.vote_action(self.b, at, action(key))
        return self.mem.bytes_at(at, K.KEY)

    def header(self, form, items, layout, row):
        at = self.block(0x20)
        if items or form.startswith("tree"):
            K.put_map(self.heap, at, form, items, layout, row)
        else:
            self.mem.put_bytes(at, struct.pack("<4Q", 0, 8, 0, 0))
        return self.mem.bytes_at(at, 0x20)

    def address_set(self, form, users):
        return self.header(form, [(u, b"") for u in sorted(users)], Q.SET, 20)

    def value(self, form, row):
        """A tracked vote: the raw tracker +0x00, weights +0x48, expiry +0x70, finished +0x7c."""
        rounds = []
        if row["round"] is not None:
            sets = b"".join(self.address_set(form, row["round"][k]) for k in ("validators", "signers"))
            records = [] if row["round"].get("no_record") else [(b"", sets)]
            rounds = [(b"", self.header(form, records, RECORDS, 0x40) + bytes([row["round"]["pending"]]) + b"\x5a" * 7)]
        out = bytearray(b"\x3e" * K.VALUE)
        name = self.block(15)
        self.mem.put_bytes(name, b"l1_vote_tracker")
        out[:0x18] = struct.pack("<3Q", 15, name, 15)
        out[0x18:0x38] = self.header(form, rounds, ROUNDS, 0x28)
        out[0x38:0x48] = struct.pack("<2d", 0.25, 1.75)
        out[0x48:0x68] = self.header(form, K.weights_items([A, B], form), K.AMAP, 0x20)
        out[0x68:0x70] = struct.pack("<d", 2 / 3)
        out[0x70:0x7C] = time_words(row["expires"])
        out[0x7C:] = bytes([row["finished"]]) + b"\x5a\x5a\x5a"
        return bytes(out)

    def lay_out(self, form, rows):
        items = [(self.key(row["key"]), self.value(form, row)) for row in rows]
        self.mem.put_bytes(self.state + TRACKER_AT, self.header(form, items, K.MAP, K.ROW))

    def vote(self, votes, weights, members, signers=()):
        """0x3691520 once per (key, voter, time). Returns the rows of the map in its order."""
        mem, m, tracker = self.mem, self.m, self.state + TRACKER_AT
        staking, out, voter, clone, now = (self.block(n, 0x77) for n in (0x400, 0x80, 0x20, K.KEY, 0x10))
        mem.put_bytes(tracker, self.header("rows", [], K.MAP, K.ROW))
        mem.put_bytes(tracker + 0x30, struct.pack("<2d", 0.0, 1.75) + b"\1")
        mem.write(staking + 0x35C, 1, 1)                # whoever has a profile may vote
        root, height = K.build_tree(self.heap, [(u, b"") for u in sorted(members)], Q.SET)
        mem.put_bytes(staking + 0x30, struct.pack("<3Q", root, height, len(members)))
        profiles = []                                   # who signs for each voter
        for u, signer in sorted({**{u: u for u in weights}, **dict(signers)}.items()):
            row = bytearray(b"\x2c" * K.PROFILE_ROW)
            row[:20], row[0x18 + 0x3C:0x18 + 0x50] = u, signer
            profiles.append((bytes(row[:0x18]), bytes(row[0x18:])))
        mem.put_bytes(staking + 0xD0, self.header("rows", profiles, None, K.PROFILE_ROW))
        stakes = [(u, bytes(4) + struct.pack("<Q", stake)) for u, stake in sorted(weights.items())]

        def active(m):
            mem.put_bytes(m.regs[X.RDI], self.header("rows", stakes, K.AMAP, 0x20))

        def weigh(m):
            mem.put_bytes(m.regs[X.RDI], self.header("rows", stakes, K.AMAP, 0x20) + struct.pack("<d", -1.0))
        for target, hook in (K.ACTIVE, active), (K.WEIGHTS, weigh):
            m.calls[target] = m.slots[target] = hook
            m.real = m.real - {target}
        if not self.patched:
            stand_ins.watch(m, TAKEN[f"the tracker {K.START:#x}"])
        keys, replies = {}, []
        for key, who, when in votes:
            vote = self.key(key)
            mem.put_bytes(clone, vote)
            mem.put_bytes(voter, who)
            mem.put_bytes(now, time_words(when))
            m.run(K.START, {X.RDI: out, X.RSI: tracker, X.RDX: K.MODE, X.RCX: now, X.R8: voter, X.R9: clone}, (staking,))
            require(mem.read(out, 2) == 0x1A2, f"the vote is taken: {mem.read(out, 2):#x}")
            replies.append(mem.read(out + 2, 1))
            keys[vote] = key                            # the map has the bytes of the first clone
        rows = []
        for at, value in K.read_map(m, tracker, K.MAP, K.ROW, K.KEY):
            rows.append(dict(key=keys[mem.bytes_at(at, K.KEY)], **self.read(value)))
        return rows, replies

    def read(self, value):
        """The parts of a tracked vote that the vectors have."""
        mem, m = self.mem, self.m
        members = lambda at: [mem.bytes_at(k, 20) for k, _ in K.read_map(m, at, Q.SET, 20, 20)]  # noqa: E731
        rounds = K.read_map(m, value + 0x18, ROUNDS, 0x28, 0)
        found = None
        if rounds:
            records = K.read_map(m, rounds[0][1], RECORDS, 0x40, 0)
            require(len(rounds) == len(records) == 1, "one round with one record")
            found = dict(pending=mem.read(rounds[0][1] + 0x20, 1), validators=members(records[0][1]),
                         signers=members(records[0][1] + 0x20))
        date, secs, nanos = struct.unpack("<3I", mem.bytes_at(value + 0x70, 12))
        return dict(round=found, expires=(K.decode_date(date), secs, nanos), finished=mem.read(value + 0x7C, 1))

    def templates(self, form, rows):
        # Both maps are kept by key (RE-010-node115-l1-vote-outcome).
        for keys in [t[0] for t in rows], *([k for k, _ in t[-1]] for t in rows):
            require(keys == sorted(set(keys)), "keys in order")
        items = []
        for ident, role, name, description, shape, hints in rows:
            at = self.block(0x98, 0xA5)
            O.template(self.b, at, (ident, role, name, description, shape, hints))
            row = self.mem.bytes_at(at, 0x98)
            items.append((row[:0x18], row[0x18:]))
        self.mem.put_bytes(self.state + TEMPLATES_AT, self.header(form, items, TEMPLATE_MAP, 0x98))

    def ask(self, closure, tag, reached):
        """Status and body of a request, and whether its copy is freed and the state unchanged."""
        mem, live = self.mem, dict(self.run.heap.live)
        before = {at: mem.bytes_at(at, size) for at, size in live.items()}
        out = X.HEAP_BASE + 0x800
        mem.put_bytes(out, b"\0" * 0x60)
        mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
        taken = collections.Counter() if self.patched else TAKEN[f"the closure {closure:#x}"]
        stand_ins.watch(self.m, taken)
        self.m.run(closure, {X.RDI: out, X.RSI: T.STATE, X.RDX: T.LABEL})
        taken.update(f"{at:#x} lock xadd" for at in LOCKS if at in self.m.seen)
        require(mem.read(T.STATE + 0x6A8, 8) == 0, "read lock released")
        require(self.patched or reached <= self.m.seen, "the readers are interpreted")
        copied = set(self.run.heap.live) - set(live)
        mem.put_bytes(R.REPLY, struct.pack("<Q", tag) + mem.bytes_at(out, 24) + b"\0" * 0x80)
        mem.put_bytes(R.OUT, b"\0" * 0x90)
        require(self.m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY}) == R.OUT, "selector")
        clean = not copied & set(self.run.heap.live) and all(
            mem.bytes_at(at, len(data)) == data for at, data in before.items())
        body = mem.bytes_at(mem.read(R.OUT + R.BODY_PTR, 8), mem.read(R.OUT + R.BODY_LEN, 8)).decode()
        return mem.read(R.OUT + R.STATUS, 2), body, clean


# ---------------------------------------------------------------- cases

def day(year, month, date):
    return K.days_from_ce(*K.date(year, month, date))


NOW = (day(2026, 12, 27), 45_296, 789_000_000)
WHEN = (NOW[0] + 7, *NOW[1:])
FIRST, LAST = K.days_from_ce(-262_143, 1), K.days_from_ce(262_142, 365)
EXPIRIES = [
    WHEN, (day(1960, 6, 1), 0, 0), (EPOCH - 1, 86_399, 999_999_999), (EPOCH, 0, 0), (EPOCH, 0, 999_999),
    (EPOCH, 0, 1_000_000), (EPOCH, 1, 0), (day(1900, 3, 1), 1, 1), (day(2000, 2, 29), 86_399, 999_999_999),
    (day(2024, 12, 31), 86_399, 999_000_000), (day(2100, 3, 1), 0, 1), (1, 0, 0), (0, 86_399, 0), (-146_097, 5, 5),
    (FIRST, 0, 0), (LAST, 86_399, 999_999_999),
]


def row(key, expires=WHEN, finished=0, round=None):
    return dict(key=key, round=round, expires=expires, finished=finished)


def one_round(validators, signers, pending=1, **more):
    return dict(pending=pending, validators=sorted(validators), signers=sorted(signers), **more)


def laid_out():
    """(name, forms, rows in key order)."""
    coin = lambda i: ("D", b"m%02d" % i)  # noqa: E731
    many = [user(i) for i in range(1, 41)]
    rounds = [None, one_round([], [B]), one_round([A], [A, B]), one_round([A, B], [B], 0), one_round([], [], 0),
              one_round([A], [A], no_record=1), one_round(many, many[:3])]
    out = [("an empty tracker", FORMS, []),
           ("rounds", FORMS, [row(coin(i), round=r, finished=i % 2) for i, r in enumerate(rounds)])]
    # Each also as the first row, which has its own code.
    out += [(f"round {i} alone", FORMS, [row(coin(0), round=r, finished=1 - i % 2)]) for i, r in enumerate(rounds)]
    out += [(f"expiry {i} alone", FORMS[::2], [row(coin(0), when)]) for i, when in enumerate(EXPIRIES)]
    out.append(("every expiry", FORMS, [row(coin(i), when, i % 3 == 0) for i, when in enumerate(EXPIRIES)]))
    out.append(("every expiry backwards", FORMS,
                [row(coin(i), when, i % 3 == 1) for i, when in enumerate(reversed(EXPIRIES))]))
    # One millisecond but for the fifth and sixth, with nanoseconds against the order of the keys.
    late = [(WHEN[0], WHEN[1], WHEN[2] + n) for n in (999_999, 1, 500_000, 0, 1_000_000, 1_000_001, 999_998)]
    out.append(("one millisecond", FORMS, [row(coin(i), when) for i, when in enumerate(late)]))
    # More than 20 rows take the merge sort, and equal ones keep the order of the keys.
    out.append(("forty rows in five milliseconds", FORMS, [
        row(coin(i), (WHEN[0], WHEN[1], (7 * i % 5) * 1_000_000 + (40 - i)), i % 2) for i in range(40)]))
    out.append(("every action", FORMS, [row(key, round=one_round([A], [A])) for key in EVERY]))
    out.append(("a question settlement", FORMS, [row(("O", SETTLE_QUESTION)), row(("E", 1, A, B, C, D))]))
    return out


def voted():
    """(name, form of the keys, votes, stake of each voter, signer set, profiles that name another key)."""
    stakes, at = {A: 40, B: 30, C: 20, D: 10}, lambda n: (NOW[0], NOW[1], NOW[2] + n)  # noqa: E731
    shuffled = [EVERY[i * 7 % len(EVERY)] for i in range(len(EVERY))]
    require(len(set(map(id, shuffled))) == len(EVERY), "each action once")
    coins = [("D", b"c"), ("D", b"ab"), ("D", b"a"), ("D", b"b")]
    out = [
        ("every action in one block, out of order", "voted", [(key, D, NOW) for key in shuffled], {**stakes, D: 1}, [A]),
        ("three votes decide", "voted", [(("D", b"BTC"), who, at(i)) for i, who in enumerate((C, A, B, D))]
         + [(("D", b"ETH"), A, at(9))], stakes, [A, B, C, D]),
        ("equal and later milliseconds", "voted", [
            (coins[0], A, at(5)), (coins[1], A, at(1_000_000)), (coins[2], A, at(999_999)), (coins[3], A, at(0)),
            (coins[1], B, at(0))], stakes, [A, B]),
        ("votes from before 1970", "voted", [
            (coins[0], A, (EPOCH - 30, 0, 0)), (coins[1], A, (EPOCH - 8, 86_399, 0)),
            (coins[2], A, (EPOCH - 7, 0, 999_999)), (coins[3], A, (EPOCH - 7, 0, 1_000_000))], stakes, [A]),
    ]
    # D has no stake, and its profile names the key of A. It may open a vote, but not add to one.
    for name, members in ("a voter without stake", [A]), ("a signer without stake", [A, D]):
        out.append((name, "voted", [(coins[0], D, NOW), (coins[1], D, NOW), (coins[1], A, NOW)],
                    {A: 40, B: 60}, members, {D: A}))
    for kind in (9, 10, 11):
        for form in ("voted ring", "voted tree"):
            keys = by_map(kind, form)
            out.append((f"operation {kind}, one id and other keyword maps", form,
                        [(keys[i * 3 % 8], A, NOW) for i in range(8)], stakes, [A]))
    return out


def tables():
    """(name, templates by id)."""
    ids = [T_CHILD, T_SIDES, T_QUESTION]
    many = [(b"t%02d" % i, (SIDES, QUESTION, CHILD)[i % 3], b"n%d" % i, b"d" * i, RING(4, 3) if i % 2 else TREE,
             HINTS[i % 4:i % 4 + i % 5]) for i in range(25)]
    prefix = [(ident, QUESTION, b"", b"", RING(0, 0), []) for ident in (b"", b"B", b"a", b"a\x00", ESC, b"ab")]
    return [("no template", []), ("one template", [T_SIDES]), ("each role", ids), ("25 templates", many),
            ("ids of one prefix, and an empty one", prefix)]


def answers(image, patches=None, only=None):
    """[(name, form, rows, reply)] of both requests, and which votes of a tracker decided."""
    votes, templates, fired = [], [], {}

    def world(name, form):
        return World(image, patches) if only in (None, (name, form)) else None

    def ask(at, name, form, rows):
        sort = {DRIFT} if len(rows) > 20 else {SORT} if len(rows) > 1 else set()
        votes.append((name, form, rows, at.ask(VOTES, VOTES_TAG, {READER, COLLECT} | sort)))
    for name, forms, rows in laid_out():
        for form in forms:
            if at := world(name, form):
                at.lay_out(form, rows)
                ask(at, name, form, rows)
    for name, form, *case in voted():
        if at := world(name, form):
            rows, fired[name, form] = at.vote(*case)
            ask(at, name, form, rows)
    for name, rows in tables():
        for form in FORMS:
            if at := world(name, form):
                at.templates(form, rows)
                reply = at.ask(TEMPLATES, TEMPLATES_TAG, {TEMPLATES, STEP} if rows else {TEMPLATES})
                templates.append((name, form, rows, reply))
    return votes, templates, fired


# One changed byte each, and the replies that must notice it: (address, byte, name, first word of the cases).
CONTROLS = [
    (0x2360EF8 + 3, 0x7D, "first row: quorumReached from another byte", "round"),
    (0x2361228 + 3, 0x7D, "later rows: quorumReached from another byte", "rounds"),
    (0x2360E2D + 2, 0x74, "first row: another word as the date", "expiry"),
    (0x2361166 + 2, 0x74, "later rows: another word as the date", "every expiry"),
    (0x2360EDA + 2, 0x4E, "first row: a time after 1970 is 0", "expiry"),
    (0x2361204 + 2, 0x4F, "later rows: a time after 1970 is 0", "every expiry"),
    (0x26996D7 + 3, 0x28, "votes: the list of the signers", "round"),
    (0x269968C + 3, 0x38, "votes: as many voters as there are signers", "round"),
    (0x26670E4, 0x72, "two rows or more are not sorted", "every expiry"),
    (0x26D1F3C + 4, 0xA8, "short lists: another word as the expiry", "one millisecond"),
    (0x26D1F4C, 0x77, "short lists: equal rows change places", "one millisecond"),
    (0x2A589CD + 3, 0xD8, "templates: another table", "each role"),
    (0x2EE46EB + 4, 0x20, "templates: the description as the name", "one template"),
    (0x2EE46C8 + 3, 0x00, "templates: a named outcome is a question", "each role"),
]


def model(rows):
    """What the reply says about the rows: (expireTime, votes, quorumReached), sorted by the time alone."""
    out = []
    for r in rows:
        days, secs, nanos = r["expires"]
        voters = None if r["round"] is None or r["round"].get("no_record") else [
            "0x" + u.hex() for u in r["round"]["validators"]]
        out.append((max(0, ((days - EPOCH) * 86_400 + secs) * 1_000 + nanos // 1_000_000), voters, bool(r["finished"])))
    return sorted(out, key=lambda r: r[0])


def state(r):
    """A row in the notation of the vectors."""
    found = r["round"]
    if found is not None:
        found = None if found.get("no_record") else dict(
            pending=bool(found["pending"]), **{k: [u.hex() for u in found[k]] for k in ("validators", "signers")})
    return dict(key=plain(r["key"]), round=found, expires=list(r["expires"]), finished=bool(r["finished"]))


def merged(replies, field, notation):
    """One vector for the forms of a map, which have the same rows and reply."""
    found = {}
    for name, form, rows, (status, body, clean) in replies:
        require(status == 200 and clean, f"{name}, {form}")
        new = {"case": name, "forms": [], field: [notation(r) for r in rows], "body": body}
        old = found.setdefault(name, new)
        require({**new, "forms": 0} == {**old, "forms": 0}, f"{name}: {form} as {old['forms']}")
        old["forms"].append(form)
    return list(found.values())


def main():
    image = X.load_image()
    votes, templates, fired = answers(image)
    lines = [f"Linux x86-64 node #115 {X.SHA256}"]
    for name, form, rows, (_, body, _) in votes:
        found = [(r["expireTime"], r["votes"], r["quorumReached"]) for r in json.loads(body)]
        require(found == model(rows), f"{name}, {form}")
    for name, form, rows, (_, body, _) in templates:
        require([r["id"] for r in json.loads(body)] == [t[0].decode() for t in rows], f"{name}, {form}")
    votes_of, templates_of = merged(votes, "rows", state), merged(templates, "templates", template)
    keys = {case["case"]: [r["key"] for r in case["rows"]] for case in votes_of}
    require(keys["every action in one block, out of order"] == keys["every action"], "the tracker sorts its keys")
    for kind in (9, 10, 11):
        got = keys[f"operation {kind}, one id and other keyword maps"]
        require(got == [plain(key) for key in by_map(kind, "voted tree")], "keyword maps are compared pair by pair")
    for request, cases, field in ("validatorL1Votes", votes_of, "rows"), ("outcomeTemplates", templates_of, "templates"):
        for case in cases:
            decided = {"".join(map(str, fired[case["case"], form])) for form in case["forms"] if form.startswith("voted")}
            lines.append(f"{request}, {case['case']} ({', '.join(case['forms'])}): {len(case[field])} rows, "
                         f"{len(case['body'])} bytes" + "".join(f", decided {bits}" for bits in sorted(decided)))
    lines += [f"stand-ins of {name}: {stand_ins.words(taken)}" for name, taken in sorted(TAKEN.items())]
    for at, value, name, word in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        chosen = [case for case in votes + templates if case[0].startswith(word)]
        changed = failed = 0
        for case, form, _, reply in chosen:
            try:
                got = answers(image, {at: value}, (case, form))
                changed += (got[0] + got[1])[0][3] != reply
            except FAILURES:
                failed += 1
        require(changed, "rejected: " + name)
        lines.append(f"control {at:#x}={value:#x}, {name}: of {len(chosen)} replies {changed} differ, {failed} fail")
    files = {
        "votes.jsonl": "".join(json.dumps(case, separators=(",", ":")) + "\n" for case in votes_of),
        "templates.jsonl": "".join(json.dumps(case, separators=(",", ":")) + "\n" for case in templates_of),
        "votes.txt": "\n".join(lines) + "\n",
    }
    for name, content in files.items():
        if "--write" in sys.argv[1:]:
            (HERE / name).write_text(content)
        require((HERE / name).read_text() == content, f"{name} differs")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
