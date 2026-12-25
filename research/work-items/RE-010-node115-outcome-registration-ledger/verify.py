#!/usr/bin/env python3
"""RE-010 #3924: which tokens, pairs, books and balances node #115 leaves for a decided vote on new outcomes.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
See README.md for the claims. This is the machine of RE-010-node115-outcome-registration with the five callees of the spot
deployment and the spot send interpreted instead of served, on an exchange state that has what they read. Each line of
cases.jsonl is one state and a list of votes, which run one after the other through the vote apply step from entry to return.

Without --write the derived table must equal the committed file byte for byte. Standard library only.

    python3 research/work-items/RE-010-node115-outcome-registration-ledger/verify.py [--write] [--only NAME]
"""

import argparse
import hashlib
import importlib.util
import json
import multiprocessing
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import R8, R14, RAX, RDI, RDX, RSI, SHA256, Halt, decode, decode_range, load_image  # noqa: E402

MAKING_PACKET = ROOT / "research/work-items/RE-010-node115-outcome-registration/verify.py"
MAKING_SHA256 = "8f748408ea8070510033eec1db4ab44acd27f02f766f3889e654bd02f22aaeef"
CASES = HERE / "cases.jsonl"
MUTANTS = HERE / "mutants.tsv"
DAYS = HERE / "days.tsv"


def load_making():
    data = MAKING_PACKET.read_bytes()
    if hashlib.sha256(data).hexdigest() != MAKING_SHA256:
        raise SystemExit("outcome-registration harness changed")
    spec = importlib.util.spec_from_file_location("outcome_registration", MAKING_PACKET)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


G = load_making()
R, V = G.R, G.V
STATE, OUT, VOTE = G.STATE, G.OUT, G.VOTE
MIN = G.MIN
u64 = G.u64
TOKEN_ROW, PAIR_ROW, BOOK_ROW, USER_ROW, DEX_ROW = G.TOKEN_ROW, G.PAIR_ROW, G.BOOK_ROW, 0x70, 0x510
# The ledger event and rayon.
SINK, RAYON = 0x3FBB2A0, 0x5BBD780
ONCE, DEX_ONCE, DEX_DEFAULT = 0x64F01D8, 0x64FDAF8, 0x64FDA80
EMPTY_GROUP = 0x450150
U64 = (1 << 64) - 1
# The recording copy keeps its ledger events in the state.
RECORD = 0x51FB310
# The books of the copies, each with the keys of new hash maps.
BOOKS = (0x23E6390, 0x591E620)
GENESIS_EVENT = MIN + 0x10
ADDRESS_HASH = 0x4717440
# The callees that stay served, with the alert, the ledger event and the list of the holders.
SERVED = ("events",)

# ---- scenarios -------------------------------------------------------------------------------------------------------
standalone, named, question = R.standalone, R.named, R.question
A, B, C = "11" * 20, "44" * 20, "33" * 20
HYPE = "22" * 20
NOBODY = "ff" * 20
# name, size decimals, wei decimals
SPECS = [["USDC", 8, 8], ["PURR", 0, 5], ["AQ", 2, 8], ["HYPE", 2, 8]]
# The first four tokens and the first pair are not of an outcome. All quotes are here.
BASE = dict(specs=SPECS, quotes={0: 0}, pairs=[[1, 0]], prices=[], free=[], free_from=0, next_outcome=10, next_question=5, today=3,
            daily_limit=50, limit=100, native=3, supplies=[], chain=3, balances=[], time=[0xFD2A29, 4321, 98765], duplicates=0)
SCENARIOS = []


def scenario(name, *votes, **changes):
    SCENARIOS.append(dict(BASE, name=name, votes=list(votes), **changes))


KINDS = (("standalone", standalone), ("named", named), ("question", question))
def give(user, token, total, hold=0):
    """A step that is no vote: earlier actions left this balance."""
    return {"give": [user, token, total, hold]}


def holder(token):
    return "32" + "00" * 11 + "%016x" % token


def add(kind, label, *votes, **changes):
    """One more outcome needs a question."""
    before = [question(name="q")] if kind == "named" else []
    scenario(kind + label, *before, *votes, **changes)


for kind, vote in (("standalone", standalone), ("named", lambda **kw: named(question=5, **kw)), ("question", question)):
    add(kind, "", vote())
    add(kind, "_twice", vote(), vote(name="again"))
    add(kind, "_quote_1", vote(quote=1), quotes={0: 0, 1: 0})
    add(kind, "_not_a_quote", vote(quote=1))
    add(kind, "_day_over", vote(), today=50)
    add(kind, "_day_nearly_over", vote(), vote(name="again"), today=48)
    add(kind, "_name_there", vote(), native=None, specs=SPECS[:3] + [["o4", 2, 8]])
    add(kind, "_name_there_later", vote(), vote(name="again"), native=None, specs=SPECS[:3] + [["o6", 2, 8]])
    add(kind, "_name_there_allowed", vote(), native=None, specs=SPECS[:3] + [["o4", 2, 8]], duplicates=1)
    add(kind, "_no_native", vote(), native=None, specs=SPECS[:3] + [["ABC", 2, 8]], balances=[[A, 3, 500, 0, 7], [B, 3, 900, 1, 8]])
    add(kind, "_dollars", vote(), balances=[[A, 0, 10**12, 0, 10**12], [NOBODY, 0, 10**12, 5, 10**12]])
    add(kind, "_other_pairs", vote(), pairs=[[1, 0], [2, 0], [2, 1], [3, 0]])
    add(kind, "_later", vote(), time=[0xFD4A2A, 86_399, 999_999_999])
    add(kind, "_index_9", vote(), specs=SPECS + [["T%d" % i, 0, 5] for i in range(5)])
    add(kind, "_index_98", vote(), specs=SPECS + [["T%d" % i, 0, 5] for i in range(94)])
    for chain in (0, 1, 2):
        add(kind, "_chain_%d" % chain, vote(), chain=chain)
    # Two tokens of an outcome that is gone.
    spare = dict(specs=SPECS + [["o4", 0, 5], ["o5", 0, 5]], free=[4, 5], supplies=[[4, U64], [5, U64]])
    whole = [[holder(t), t, U64, 0, 184467440737095] for t in (4, 5)]
    add(kind, "_free", vote(), balances=whole, **spare)
    add(kind, "_free_with_pairs", vote(), balances=whole, pairs=[[1, 0], [4, 0], [5, 0]], **spare)
    add(kind, "_free_other_pair", vote(), balances=whole, pairs=[[1, 0], [4, 1], [5, 0]], **spare)
    add(kind, "_free_from_5", vote(), balances=whole, free_from=5, **spare)
    add(kind, "_free_not_whole", vote(), balances=[whole[0][:2] + [U64 - 1, 0, 5], whole[1]], **spare)
    add(kind, "_free_held", vote(), balances=[whole[0][:3] + [1, 5], whole[1]], **spare)
HOLDERS = (("one", [give(A, 4, 7)]), ("two", [give(A, 4, 7), give(B, 4, 10**9)]), ("hold", [give(A, 4, 7, 7)]), ("other_side", [give(A, 5, 7)]),
           ("nothing", [give(A, 4, 0)]), ("system", [give(A, 4, 7), give(HYPE, 4, 8), give(C, 4, 9)]), ("all", [give(A, 4, U64)]), ("too_much", [give(A, 4, U64), give(B, 4, 1), give(C, 4, 5)]),
           ("half", [give(A, 4, 1 << 63), give(B, 4, 1 << 63)]), ("dollars", [give(A, 0, 10**12), give(A, 4, 100_000)]))
for label, rows in HOLDERS:
    more = [named(question=5, name="more"), named(question=5, name="last")]
    scenario("holders_%s" % label, question(), *rows, *more)
    scenario("holders_%s_chain_0" % label, question(), *rows, *more, chain=0)
# The price of the new token goes through the first pair of its quote token with USDC, if there is one.
for label, quote, changes in (("1", 1, {}), ("1_priced", 1, dict(prices=[7_000_003])), ("1_divided", 1, dict(prices=[10**15 + 1])),
                              ("1_too_much", 1, dict(prices=[2**63])), ("2_no_pair", 2, {}), ("2_far_pair", 2, dict(pairs=[[1, 0], [2, 1]])),
                              ("2_second_pair", 2, dict(pairs=[[1, 0], [2, 1], [2, 0]], prices=[11, 13, 12_345_678]))):
    scenario("holders_quote_" + label, question(quote=quote), give(A, 4, 7), give(B, 4, 123_456_789), named(question=5, quote=quote, name="more"),
             quotes={0: 0, quote: 0}, **changes)
scenario("day_over_after_holders", question(), give(A, 4, 9), named(question=5, name="more"), named(question=5, name="last"), daily_limit=7)


# ---- machine ---------------------------------------------------------------------------------------------------------
class Text:
    def __init__(self, inner):
        self.inner = inner
        self.stubs, self.reached = inner.stubs, inner.reached

    def __contains__(self, target):
        return target in self.inner


class Ledger(G.Exchange):
    def __init__(self, image, copy, sc, patches=None):
        self.sc, self.copy, self.image = sc, copy, image
        # The fields after +0x7c0 come later in one copy of the state.
        self.shift = copy["books"] - 0x3AE0
        self.m, self.heap = V.machine(image, {copy["ledger"]["events"], G.ALERT, G.HOLDERS, SINK, RECORD, RAYON}, patches)
        m, heap, w = self.m, self.heap, self.m.memory.write
        put = m.memory.put_bytes
        self.log = []
        put(STATE, bytes(0x5900 + self.shift))
        for at, stride, key in ((V.OUTCOMES, V.OUTCOME_ROW, 0x98), (V.QUESTIONS, V.QUESTION_ROW, 0x70), (0x120, 0x18, 8), (0xD8, 0x18, 8)):
            G.index_map(m, heap, STATE + at, [], stride, key)
        put(STATE + 0x290, R.id_set(heap, sc["free"]))
        self.ring(STATE + 0x378, [u64(k) + u64(v) for k, v in sorted(sc["quotes"].items())])
        for at in (0x2F8, 0x338, 0x570, 0x5B0, 0x610):
            self.ring(STATE + at, [])
        self.ring(STATE + 0x590, [u64(token) + u64(most) for token, most in sc["supplies"]])
        self.ring(STATE + 0x3FC8 + self.shift, [])
        for at in (0xA18, 0x3F08):
            self.ring(STATE + at + self.shift, [])
        put(STATE + V.TEMPLATES, V.map_bytes(heap, "rows", [], None, 8))
        put(STATE + V.VENUES, V.map_bytes(heap, "rows", [], None, 8))
        # The words that three constructors leave, and their Once.
        for at, words in ((G.NO_BALANCES, (0, 8, 0, 0, 0, 8, 0, 0, 0, 0)), (DEX_DEFAULT, (0, 8, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0xF6401A, 0))):
            m.memory.statics.update({at + 8 * i: value for i, value in enumerate(words)})
        # The record of an address without one, as in RE-004-i3908-spot-deploy-admission.
        m.memory.statics.update({0x64FD9B0 + 8 * i: word for i, word in enumerate((0, 0, 0, 0, 0, 0, 0xF6401A))})
        m.memory.statics.update({G.NO_BALANCES_ONCE: 0, DEX_ONCE: 0, 0x64FD9EC: 0, 0x64FD9F0: 0})
        put(STATE + 0x60, struct.pack("<III", *sc["time"]))
        # The dates of the previous block.
        put(STATE + 0x6C, struct.pack("<III", *sc["time"]))
        if sc["native"] is not None:
            w(STATE + 0x80, 8, 1)
            w(STATE + 0x88, 8, sc["native"])
        rows = []
        for i, (name, size, wei) in enumerate(sc["specs"]):
            row = bytearray(TOKEN_ROW)
            row[0x30:0x48] = V.text(heap, name)
            row[0x48:0x4A] = bytes([size, wei])
            linked = [p for p, (base, _) in enumerate(sc["pairs"]) if base == i]
            row[0x50:0x68] = self.vec([u64(p) for p in linked], 8)
            row[0x68:0x70] = row[0x80:0x88] = u64(MIN)
            rows.append(bytes(row))
        put(STATE + 0xA8, self.vec(rows, TOKEN_ROW))
        put(STATE + 0x90, self.vec([u64(b) + u64(q) + bytes(16) for b, q in sc["pairs"]], PAIR_ROW))
        put(STATE + copy["books"] - 8, self.vec([bytes(0x108) + u64(px) + u64(i) + bytes(8) for i, px in enumerate(sc["prices"] or [7] * len(sc["pairs"]))], BOOK_ROW))
        self.balances_map(sc["balances"])
        # Maps without rows: the user records and, for a transfer, the vaults and sub-accounts.
        for at in (0x968, 0x3CA0):
            for i, value in enumerate((0, 8, 0, EMPTY_GROUP, 0, 0, 0, 0x1111, 0x2222)):
                w(STATE + at + self.shift + 8 * i, 8, value)
        # One perpetual DEX without markets and users.
        dex = heap.take(DEX_ROW, 0)
        for i, value in enumerate((1, dex, 1)):
            w(STATE + 0x7C0 + self.shift + 8 * i, 8, value)
        w(STATE + 0xB9A + self.shift, 1, sc["chain"])
        w(STATE + 0x3E8, 1, sc["duplicates"])
        for at, value in ((0x238, sc["next_outcome"]), (0x240, sc["next_question"]), (0x250, sc["today"]),
                          (0x260, sc["daily_limit"]), (0x258, sc["free_from"]), (0x280, sc["limit"]), (0x288, 100)):
            w(STATE + at, 8, value)
        m.memory.statics[ONCE] = 0
        self.tls = heap.take(0x20)
        heap.live.pop(self.tls)
        put(self.tls, struct.pack("<QQQQ", 0x1111, 0x2222, 1, 0))
        self.book_new()
        m.calls = {copy["ledger"]["events"]: self.events, G.HOLDERS: self.find_holders, SINK: self.sink, RECORD: self.sink, RAYON: self.rayon}
        m.slots.update({G.ALERT: self.alert, SINK: self.sink, RECORD: self.sink, RAYON: self.rayon})
        m.step_limit = 20_000_000

    # -- the state ---------------------------------------------------------------------------------------------------
    def vec(self, rows, stride):
        if not rows:
            return u64(0) + u64(8) + u64(0)
        at = self.heap.take(stride * len(rows))
        self.m.memory.put_bytes(at, b"".join(rows))
        return u64(len(rows)) + u64(at) + u64(len(rows))

    def ring(self, at, rows):
        """A sorted map in its flat form: capacity, rows, first row, length."""
        cap, ptr, size = struct.unpack("<QQQ", self.vec(rows, len(rows[0]) if rows else 8))
        self.m.memory.put_bytes(at, struct.pack("<QQQQ", cap, ptr, 0, size))

    def balances_map(self, balances):
        """User, then token, total, hold and entry value of each balance."""
        m, heap, w, r = self.m, self.heap, self.m.memory.write, self.m.memory.read
        users = {}
        for user, *row in balances:
            users.setdefault(user, []).append(row)
        at, slots, n = STATE + 0x3F0, 16, len(users)
        data = heap.take(max(1, n) * USER_ROW)
        ctrl = heap.take(8 * slots + slots + 16, 0xFF) + 8 * slots
        keys = (0x0123456789ABCDEF, 0xFEDCBA9876543210)
        for i, (user, rows) in enumerate(users.items()):
            row = data + USER_ROW * i
            m.memory.put_bytes(row, bytes(USER_ROW))
            self.ring(row, [struct.pack("<QQQQ", *x) for x in sorted(rows)])
            w(row + 0x28, 8, 8)
            m.memory.put_bytes(row + 0x58, bytes.fromhex(user))
            hashed = m.run(ADDRESS_HASH, {RDI: keys[0], RSI: keys[1], RDX: row + 0x58})
            w(row + 0x50, 8, hashed)
            slot = next(s for j in range(slots) if r(ctrl + (s := (hashed + j) & slots - 1), 1) == 0xFF)
            w(ctrl + slot, 1, hashed >> 57)
            w(ctrl + slots + slot, 1, hashed >> 57)
            w(ctrl - 8 * (slot + 1), 8, i)
        for i, value in enumerate((max(1, n), data, n, ctrl, slots - 1, 14 - n, n) + keys):
            w(at + 8 * i, 8, value)

    def book_new(self):
        """The fs-relative instructions of 0x23e6390 (the keys of a new hash map) read a block of the heap."""
        m, tls = self.m, self.tls

        def moved(operand):
            if operand and operand[0] == "m":
                return operand[:4] + (operand[4] + tls + 0x450,) + operand[5:]
            return operand

        for va in BOOKS:
            end, found = self.image.exact_fde(va)[1], []
            while va < end:
                code = bytes(m.read_code(va, 17))
                fs = code[0] == 0x64
                row = decode(lambda _, count: code[1:1 + count], va) if fs else decode(m.read_code, va)
                if fs:
                    found.append(va)
                    row.a, row.b, row.size, row.next = moved(row.a), moved(row.b), row.size + 1, row.next + 1
                    m.cache[va] = row
                va = row.next
            if len(found) != 4:
                raise Halt("%d fs-relative instructions" % len(found))

    # -- served ------------------------------------------------------------------------------------------------------
    def rayon(self, m):
        raise Halt("rayon")

    def sink(self, m):
        """The ledger event 0x3fbb2a0(sink, users, time, context, event), which owns the users and the event."""
        r, regs = m.memory.read, m.regs
        if regs[RDI] != STATE + (0xB9B + self.shift if self.copy["label"] != "recording" else 0x7C0) or r(regs[RSI] + 0x10, 8) != 1:
            raise Halt("ledger event %#x" % (regs[RDI] - STATE))
        user = m.memory.bytes_at(r(regs[RSI] + 8, 8), 20).hex()
        kind = r(regs[R8], 8)
        if kind != GENESIS_EVENT:
            raise Halt("ledger event %#x" % kind)
        name = self.string(regs[R8] + 8)
        amount = r(regs[R8] + 0x20, 8)
        if self.heap.live.pop(r(regs[RSI] + 8, 8)) != 20 * r(regs[RSI], 8):
            raise Halt("users of a ledger event")
        self.drop(regs[R8] + 8)
        self.log.append(["genesis", user, name, "%016x" % amount])


    def find_holders(self, m):
        """0x3c6ddd0 runs on other threads. What it returns is read from 0x3914b40: see the README of the packet before."""
        r, w = m.memory.read, m.memory.write
        context = r(m.regs[RSI] + 0x10, 8)
        fallback, new = r(r(context + 8, 8), 8), r(r(context + 0x10, 8), 8)
        if m.regs[RSI] and m.memory.bytes_at(r(context, 8), 20) != G.system(fallback):
            raise Halt("holders context")
        rows = [bytes.fromhex(user) + bytes(4) + u64(new) + u64(total) for user, token, total, *_ in self.users()
                if token == fallback and total and user != G.system(fallback).hex()]
        self.log.append(["holders", fallback])
        cap, ptr, size = struct.unpack("<QQQ", self.vec(rows, 0x28))
        for i, value in enumerate((cap, ptr, 0, size)):
            w(m.regs[RDI] + 8 * i, 8, value)
        m.regs[RAX] = m.regs[RDI]

    # -- the state after a vote --------------------------------------------------------------------------------------
    def rows(self, at, stride):
        """Rows of a sorted map in its flat form, first to last."""
        r = self.m.memory.read
        cap, ptr, head, size = (r(at + 8 * i, 8) for i in range(4))
        if cap >= MIN:
            raise Halt("a map at %#x is a tree" % (at - STATE))
        return [ptr + stride * ((head + i) % cap) for i in range(V.limit(size))]

    def users(self):
        r, data = self.m.memory.read, self.m.memory.bytes_at
        out = []
        for i in range(r(STATE + 0x400, 8)):
            row = r(STATE + 0x3F8, 8) + USER_ROW * i
            rest = [r(row + 0x20 + 8 * j, 8) for j in range(6)]
            if rest != [0, 8, 0, 0, 0, 0]:
                raise Halt("user state %s" % rest)
            out += [[data(row + 0x58, 20).hex(), *struct.unpack("<QQQQ", data(at, 32))] for at in self.rows(row, 32)]
        return out

    def ledger(self):
        r, data = self.m.memory.read, self.m.memory.bytes_at
        text = lambda at: V.read_text(self.m, at, {})  # noqa: E731
        tokens, start = [], self.sc["specs"]
        for i in range(r(STATE + 0xB8, 8)):
            row = self.token(i)
            linked = [r(r(row + 0x58, 8) + 8 * j, 8) for j in range(r(row + 0x60, 8))]
            seeded = [r(row + 8 * j, 8) for j in range(r(row, 1) + 1)]
            if i < len(start):
                tokens.append([linked, seeded])
                continue
            if r(row + 0x10, 8) or r(row + 0x100, 1) or r(row + 0x142, 1) or r(row + 0x110, 8) or [r(row + at, 8) for at in (0x68, 0x80)] != [MIN] * 2:
                raise Halt("token row %d" % i)
            tokens.append([text(row + 0x30), *data(row + 0x48, 2), linked, seeded, data(row + 0x20, 16).hex(), r(row + 0xF0, 8), r(row + 0xF8, 8),
                           r(row + 0x118, 8), list(struct.unpack("<III", data(row + 0x120, 12)))])
        pairs, books = [], r(STATE + self.copy["books"], 8)
        if r(STATE + 0xA0, 8) != r(STATE + self.copy["books"] + 8, 8):
            raise Halt("a pair without a book")
        for i in range(r(STATE + 0xA0, 8)):
            row, book = r(STATE + 0x98, 8) + PAIR_ROW * i, books + BOOK_ROW * i
            words = [r(book + 8 * j, 8) for j in range(BOOK_ROW // 8)]
            if i >= len(self.sc["pairs"]):
                expected = [0, 8, 0, EMPTY_GROUP, 0, 0, 0, 0, 8, 0, EMPTY_GROUP, 0, 0, 0, words[14], words[15], 0, 8, 0, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0,
                            8, 0, 0, words[33], i, 0]
                if words != expected:
                    raise Halt("book %s" % words)
            pairs.append([r(row, 8), r(row + 8, 8), list(struct.unpack("<III", data(row + 0x10, 12))), words[0x108 // 8]])
        staged = []
        for row in self.rows(STATE + 0x570, 0x60):
            if r(row + 0x40, 8) or r(row + 0x48, 8) or r(row + 0x58, 8):
                raise Halt("staged genesis")
            staged.append([r(row, 8), [[data(at, 20).hex(), r(at + 0x18, 8)] for at in self.rows(row + 8, 0x20)]])
        credited = []
        for row in self.rows(STATE + 0x610, 0x30):
            credited.append([data(row, 20).hex(), G.read_set(self.m, row + 0x18, {})])
        liquidity = []
        for row in self.rows(STATE + 0x3FC8 + self.shift, 0x28):
            if [r(row + 8 * j, 8) for j in range(1, 5)] != [MIN, 0, 0, 0]:
                raise Halt("hyperliquidity with orders")
            liquidity.append(r(row, 8))
        records = []
        for i in range(r(STATE + 0x978 + self.shift, 8)):
            row = r(STATE + 0x970 + self.shift, 8) + 0x60 * i
            words = [r(row + 8 * j, 8) for j in range(1, 9)]
            if [words[0], *words[3:7]] != [0, 0, 0, 0, 0xF6401A]:
                raise Halt("record of a user %s" % words)
            records.append([data(row + 0x48, 20).hex(), *words[1:3]])
        return dict(tokens=tokens, records=records, pairs=pairs, users=self.users(), staged=staged, credited=credited, liquidity=liquidity,
                    ids=[[data(row, 16).hex(), r(row + 16, 8)] for row in self.rows(STATE + 0x2F8, 24)],
                    supplies=[[r(row, 8), r(row + 8, 8)] for row in self.rows(STATE + 0x590, 16)],
                    reserved=[text(row) for row in self.rows(STATE + 0x338, 0x30)])

    def give(self, user, token, total, hold):
        """What earlier actions left: a balance."""
        rows = [row for row in self.users() if row[:2] != [user, token]]
        self.balances_map(rows + [[user, token, total, hold, 0]])


def run(image, copy, sc, patches=None, seen=None, reached=None):
    x = Ledger(image, copy, sc, patches)
    m, heap = x.m, x.heap
    steps = []
    for vote in sc["votes"]:
        if "give" in vote:
            x.give(*vote["give"])
            continue
        m.memory.put_bytes(VOTE, V.vote_bytes(heap, vote, "rows"))
        m.memory.put_bytes(OUT, b"\xEE" * 0x70)
        x.log = []
        if m.run(copy["apply"], {RDI: OUT, RSI: VOTE, RDX: STATE}) != OUT:
            raise Halt("return value is not the reply pointer")
        reply = V.reply(m)
        if reply == [0xEE]:
            reply = [0xEE, m.memory.bytes_at(m.memory.read(OUT + 8, 8), V.limit(m.memory.read(OUT + 0x10, 8))).decode()]
        steps.append(dict(reply=reply, log=x.log))
    if seen is not None:
        seen |= m.seen
    if reached is not None:
        reached |= m.real.reached
    return json.dumps(dict({k: v for k, v in sc.items() if k in ("name", "votes") or v != BASE.get(k)}, steps=steps, after=x.state()[0],
                           ledger=x.ledger()), separators=(",", ":"))


# ---- the end of a day ------------------------------------------------------------------------------------------------
# In the begin block, after the prune of the votes: its first instruction and the first one behind it, with the state
# in r14 and in a word of the frame.
DAY_STEP = {"central": (0x2BE5CE5, 0x2BE5FEA, 0x18), "timed": (0x54BCC64, 0x54BCF5A, 0x18), "recording": (0x54B0615, 0x54B091A, 0x18)}
DAY_CASES = [(day + change, second, day) for day, second in ((0xFD2A29, 4321), (0xFD2A29, 0), (0x7FFFFFFF, 86_399), (-0x2000, 0))
             for change in (-0x2000, -0x10, -1, 0, 1, 0x10) if day + change < 1 << 31] + [(0, 5, 0xFD2A29), (0xFD2A29, 5, 0), (-1, 5, 0), (0, 5, -1)]


class Behind(Exception):
    pass


def day_step(image, copy, case, patches=None, seen=None):
    """Whether the step wrote zero to the daily counts: that of the votes, and those of two deployers."""
    before, second, day = case
    x = Ledger(image, copy, BASE, patches)
    m, put = x.m, x.m.memory.put_bytes
    start, end, at = DAY_STEP[copy["label"]]
    put(STATE + 0x60, struct.pack("<iII", day, second, 7))
    put(STATE + 0x6C, struct.pack("<iII", before, 86_399, 7))
    # The count is at +0x38 of the value, behind a key of 0x18 bytes.
    x.ring(STATE + V.VENUES, [bytes([n]) * 0x50 + u64(n) + bytes([n]) * 0x10 for n in (5, 6)])
    inner = m.step

    def step(row):
        if row.next == end or row.va == end:
            raise Behind
        return inner(row)
    m.step = step
    # run() pushes the words below its return address, so word 0 of the frame is that address.
    frame = [0x7777777777777777] * 0xC0
    frame[at // 8] = STATE
    try:
        m.run(start, {R14: STATE}, stack=frame[1:])
        raise Halt("the step returned")
    except Behind:
        pass
    if seen is not None:
        seen |= m.seen
    r = m.memory.read
    rows = r(STATE + V.VENUES + 8, 8)
    for n, row in ((5, rows), (6, rows + 0x68)):
        if m.memory.bytes_at(row, 0x50) != bytes([n]) * 0x50 or m.memory.bytes_at(row + 0x58, 0x10) != bytes([n]) * 0x10:
            raise Halt("row of a deployer")
    after = [r(STATE + 0x250, 8), r(rows + 0x50, 8), r(rows + 0xB8, 8)]
    if after not in ([BASE["today"], 5, 6], [0, 0, 0]):
        raise Halt("daily counts %s" % after)
    return after == [0, 0, 0]


def days(image, copy, patches=None):
    return "previous\ttoday\tsecond\tends\n" + "".join(
        "%d\t%d\t%d\t%d\n" % (case[0], case[2], case[1], day_step(image, copy, case, patches)) for case in DAY_CASES)


def table(image, copy, patches=None, reached=None):
    lines = []
    for sc in SCENARIOS:
        try:
            lines.append(run(image, copy, sc, patches, reached=reached))
        except Exception as e:  # noqa: BLE001 - listed, and refused by main
            lines.append("halt %s: %s %s" % (sc["name"], type(e).__name__, e))
    return "\n".join(lines) + "\n"


# ---- mutants ---------------------------------------------------------------------------------------------------------
# The step that opens the book of a pair, and the placing of its orders, of which there are none here.
MUTATED = (0x2C57090, 0x38BC000)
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
        rows += [(job[0], job[1], result) for job, result in zip(jobs, pool.imap(mutant, jobs))]
    return sorted(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--no-mutants", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    all_copies = G.copies(image)
    if args.only:
        for sc in SCENARIOS:
            if sc["name"] == args.only:
                print(run(image, all_copies[0], sc))
        return
    if len({sc["name"] for sc in SCENARIOS}) != len(SCENARIOS):
        raise SystemExit("a name is used twice")
    tables = []
    for c in all_copies:
        reached = set()
        tables.append(table(image, c, reached=reached))
        real = [name for name in c["ledger"] if c["ledger"][name] in reached]
        print("%s: apply %#x, %d callees interpreted, with %s" % (c["label"], c["apply"], len(reached), ", ".join(real)))
        missing = set(c["ledger"]) - set(real) - set(SERVED)
        if missing:
            raise SystemExit("not reached: %s" % sorted(missing))
    good = tables[0]
    halts = [x for t in tables for x in t.splitlines() if x.startswith("halt")]
    if halts:
        raise SystemExit("\n".join(halts[:20]) + "\n%d halts" % len(halts))
    if any(t != good for t in tables):
        raise SystemExit("the copies differ")
    votes = sum("give" not in vote for sc in SCENARIOS for vote in sc["votes"])
    print("%d scenarios with %d votes, identical in the three copies" % (len(SCENARIOS), votes))
    ends = [days(image, c) for c in all_copies]
    if ends != ends[:1] * 3:
        raise SystemExit("the day steps differ")
    print("%d pairs of days, identical in the three copies" % len(DAY_CASES))
    if args.write:
        CASES.write_text(good)
        DAYS.write_text(ends[0])
    elif DAYS.read_text() != ends[0]:
        raise SystemExit("days.tsv differs from the derived table")
    if CASES.read_text() != good:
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
