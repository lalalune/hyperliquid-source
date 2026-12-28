#!/usr/bin/env python3
"""RE-004 #3908: the spotDeploy arms that store a record, run from node #115 bytes through the
handler 0x2948700 to its return.

  requestEvmContract   0x2948dce -> 0x2c54260, 0x2dc8290   exchange +0x5f0 (token -> address, i8)
  setTokenAnnotation   0x2948e1c -> 0x2935220 (copy), 0x2c543a0, 0x3be2390, 0x3c4a260   row +0x80
  setDeployerLabel     0x2948dfc -> 0x446ab10, 0x2c55890, 0x446a8e0, 0x26f7950   exchange +0x2b0

The machine and exchange are those of RE-004-i3908-spot-token-switches.

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "spot_token_switches", ROOT / "research/work-items/RE-004-i3908-spot-token-switches/emulate.py")
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)
A, R, X, P = S.A, S.R, S.X, S.P
EXCH, H, I64_MIN, ROW = S.EXCH, S.H, S.I64_MIN, S.ROW

FDES = {0x2C54260: 0x2C54395, 0x2DC8290: 0x2DC83E5, 0x2935220: 0x29353ED, 0x2C543A0: 0x2C544EF, 0x3BE2390: 0x3BE289F,
        0x3C4A260: 0x3C4A57F, 0x446AB10: 0x446AD57, 0x2C55890: 0x2C55A1B, 0x446A8E0: 0x446AB09, 0x26F7950: 0x26F7D31}
SLOTS = {0x64E7C70: 0x3BE2390, 0x64E7CF8: 0x3C4A260, 0x64E5FE8: 0x446AB10, 0x64E7D18: 0x446A8E0, 0x64E6A68: 0x446AF70}

OFF_REQUESTS, OFF_LABELS, OFF_DEXES, OFF_NAMES, OFF_SWITCH = 0x5F0, 0x2B0, 0x7C0, 0x218, 0x37D9
AREA = H + 0xA0000
WORDS, STORED, REQS, DEXES, SCHEMAS = AREA, AREA + 0x2000, AREA + 0x4000, AREA + 0x6000, AREA + 0xA000
NAMES68, LABELS, LABELS_CTRL, TEXTS = AREA + 0xC000, AREA + 0xD000, AREA + 0xDF00, AREA + 0xE000
DAY = 86_400

SENDERS = R.SENDERS
C1, C2, C3 = (bytes([v]) * 19 + b"\x01" for v in (0xC1, 0xC2, 0xC3))
CONTRACTS = {"c1": C1, "c2": C2, "c3": C3, "zero": bytes(20)}
# token -> contract that is set (row +0x12c, +0x12d)
SET = {"-": {}, "own": {2: "c1"}, "other": {5: "c1"}, "zero": {5: "zero"}, "both": {2: "c1", 5: "c2"}, "first": {0: "c1"},
       "last": {9: "c1"}}
REQUESTS = {"-": ("ring", []), "own": ("ring", [2]), "two": ("ring", [1, 4]), "some": ("ring", [0, 2, 7]),
            "leaf": ("tree", [1, 4]), "leaf2": ("tree", [0, 2, 7]), "full": ("tree", list(range(3, 14)))}
DECIMALS = (-128, -3, -2, -1, 0, 7, 18, 19, 127)

ANNOTATIONS = {
    "plain": ("defi", "A token", None, []), "empty": ("", "", None, []), "all": ("x" * 15, "y" * 400, "z" * 9, ["a" * 10, "b" * 10]),
    "cat16": ("x" * 16, "", None, []), "desc401": ("", "y" * 401, None, []), "name10": ("", "", "z" * 10, []),
    "name0": ("", "", "", []), "words3": ("", "", None, ["a", "b", "c"]), "word11a": ("", "", None, ["a" * 11, "b"]),
    "word11b": ("", "", None, ["a", "b" * 11]), "word0": ("", "", None, ["", ""]), "one": ("", "", "N", ["k"]),
    "utf": ("\u20ac" * 5, "\u00e9" * 200, "\u20ac" * 3, ["\u00e9" * 5]), "utf16": ("\u00e9" * 8, "", None, []),
    "twice": ("", "", None, ["k", "k"]), "cat16words3": ("x" * 16, "", None, ["a", "b", "c"]),
}
# the time of the stored annotation, as (days, seconds, nanoseconds) before the block; None: there is none
AGES = {"-": None, "0": (0, 0, 0), "1s": (0, 1, 0), "day-1ns": (0, DAY - 1, 999_999_999), "day": (1, 0, 0),
        "day+1ns": (1, 0, 1), "week": (7, 0, 0), "future": (0, -1, 0), "epoch": "epoch", "max": "max"}

LABELS_TEXT = ["", "a", "ab", "abcd", "abcde", "Ab", "a1", "a-", "\u00e9", "\u00e9\u00e9", "a\u20ac", "hl", "ahlb", "aHLb", "HL",
               "hyp", "usd", "usdc", "eth", "btc", "sol", "nyse", "cme", "hkex", "lse", "krx", "sgx", "cboe", "ice", "nice",
               "spot", "spo", "pot", "xyz", "vntl", "ven", "lab", "abc", "zz", "x" * 100, "x" * 101, "{a", "`a", "az"]
# (other DEXes with Main first or none, names at +0x218 as ring or tree, labels in order)
NAMED = {
    "none": ([], ("ring", []), []),
    "main": ([None], ("ring", []), []),
    "dexes": ([None, "xyz", "vntl"], ("ring", ["ven"]), [("V", "lab")]),
    "own": ([None, "xyz"], ("ring", []), [("U", "abc")]),
    "ownlast": ([None, "xyz"], ("tree", ["zz", "ven"]), [("V", "lab"), ("Z", "abc"), ("U", "pot")]),
    "tree": ([None, "xyz"], ("tree", ["zz", "ven"]), [("V", "lab"), ("Z", "abc")]),
    "wrap": ([None], ("wrap", ["ven", "zz"]), []),
}

# (action, token, sender, argument, state, chain)
OPS = [(6, t, s, "%s/%d" % (c, d), "%s/%s/0" % (st, rq), 0)
       for t, s, c, st, rq in [(2, "U", "c1", st, rq) for st in SET for rq in ("-", "some")] +
       [(2, "U", "c3", "both", rq) for rq in REQUESTS] + [(2, "U", "c3", "-", rq) for rq in REQUESTS] +
       [(4, "V", "c3", "other", rq) for rq in REQUESTS] + [(0, "W", "zero", st, "two") for st in SET] +
       [(2, "V", "c1", "-", "-"), (999, "U", "c1", "-", "-")] for d in DECIMALS]
OPS += [(6, 2, "U", "%s/%d" % (c, d), "%s/-/%d" % (st, on), chain) for chain in range(6) for on in (0, 1, 2)
        for c, st, d in (("c1", "-", 0), ("c1", "other", 0), ("c1", "-", 19))]
OPS += [(6, 999, "U", "c1/0", "-/-/%d" % on, 3) for on in (0, 1)]
OPS += [(8, t, s, a, age, 0) for t, s in ((2, "U"), (4, "V"), (0, "W")) for a in ANNOTATIONS for age in AGES]
OPS += [(8, t, s, "plain", "-", 0) for t, s in ((2, "V"), (999, "U"), (0, "U"))]
OPS += [(10, 0, s, t, n, 0) for s in "UVW" for t in LABELS_TEXT for n in NAMED]


def setup(patches=None):
    img, m, state = S.setup(patches)
    rel = img.relative()
    for start, end in FDES.items():
        assert img.exact_fde(start)[1] == end, hex(start)
    for slot, target in SLOTS.items():
        assert rel[slot] == target, hex(slot)
    return img, m, state


class Texts:
    """Strings below one another, each with its own capacity."""

    def __init__(self, mem, at):
        self.mem, self.at = mem, at

    def put(self, where, text):
        data = text.encode()
        ptr = self.at if data else 1
        self.mem.put_bytes(self.at, data)
        self.at += (len(data) + 15) & ~15
        R.put_vec(self.mem, where, ptr, len(data))


def put_annotation(mem, at, texts, vec, value):
    category, description, name, words = value
    texts.put(at, category)
    texts.put(at + 0x18, description)
    for i, word in enumerate(words):
        texts.put(vec + 24 * i, word)
    R.put_vec(mem, at + 0x30, vec if words else 8, len(words))
    if name is None:
        mem.write(at + 0x48, 8, I64_MIN)
    else:
        texts.put(at + 0x48, name)


def text_at(mem, at):
    size = mem.read(at + 0x10, 8)
    return mem.bytes_at(mem.read(at + 8, 8), size) if size else b""


def read_annotation(mem, at):
    if mem.read(at, 8) == I64_MIN:
        return "-"
    words, n = mem.read(at + 0x38, 8), mem.read(at + 0x40, 8)
    name = "-" if mem.read(at + 0x48, 8) == I64_MIN else "=" + text_at(mem, at + 0x48).hex()
    return ";".join([text_at(mem, at).hex(), text_at(mem, at + 0x18).hex(), name,
                     ",".join("=" + text_at(mem, words + 24 * i).hex() for i in range(n)) or "-",
                     mem.bytes_at(at + 0x60, 12).hex()])


def stamp_before(now, age):
    if age == "epoch":
        return struct.pack("<iII", 0xF6401A, 0, 0)
    if age == "max":
        return mem_max
    day, second, nano = struct.unpack("<iII", now)
    total = second - age[1]
    nano -= age[2]
    if nano < 0:
        nano, total = nano + 10 ** 9, total - 1
    day_shift, total = divmod(total, DAY)
    return struct.pack("<iII", add_days(day, day_shift - age[0]), total, nano)


def add_days(date, days):
    """Chrono 0.4.38 NaiveDate: year << 13 | ordinal << 4 | flags."""
    import datetime
    value = datetime.date(date >> 13, 1, 1) + datetime.timedelta(days=(date >> 4 & 0x1FF) - 1 + days)
    first = datetime.date(value.year, 1, 1)
    leap = first.replace(year=value.year + 1) - first == datetime.timedelta(days=366)
    flags = (0 if leap else 8) | ((first.weekday() + 6) % 7 or 7)
    return value.year << 13 | ((value - first).days + 1) << 4 | flags


mem_max = None


def put_requests(mem, form, tokens):
    at = EXCH + OFF_REQUESTS
    rows = [(t, bytes([0xD0 + t]) * 20, t - 1) for t in tokens]
    if form == "ring":
        for i, (t, address, extra) in enumerate(rows):
            mem.put_bytes(REQS + 32 * i, struct.pack("<Q20sb3x", t, address, extra))
        words = (len(rows), REQS if rows else 8, 0, len(rows))
    else:
        leaf = bytearray(b"\x5a" * 0x150)
        struct.pack_into("<Q", leaf, 0, 0)
        for i, (t, address, extra) in enumerate(rows):
            struct.pack_into("<Q", leaf, 8 + 8 * i, t)
            struct.pack_into("<20sb", leaf, 0x64 + 21 * i, address, extra)
        struct.pack_into("<H", leaf, 0x62, len(rows))
        mem.put_bytes(REQS, bytes(leaf))
        words = (I64_MIN, REQS, 0, len(rows))
    for i, v in enumerate(words):
        mem.write(at + 8 * i, 8, v)


def read_requests(mem):
    cap, buf, head, count = (mem.read(EXCH + OFF_REQUESTS + 8 * i, 8) for i in range(4))
    out = []
    if cap != I64_MIN:
        for i in range(count):
            at = buf + 32 * ((head + i) % cap)
            out.append((mem.read(at, 8), mem.bytes_at(at + 8, 21)))
    else:
        def walk(node, height):
            n = mem.read(node + 0x62, 2)
            for i in range(n + 1):
                if height:
                    walk(mem.read(node + 0x150 + 8 * i, 8), height - 1)
                if i < n:
                    out.append((mem.read(node + 8 + 8 * i, 8), mem.bytes_at(node + 0x64 + 21 * i, 21)))
        if buf:
            walk(buf, head)
    if len(out) != count or [t for t, _ in out] != sorted({t for t, _ in out}):
        raise X.Halt("request map")
    return ",".join("%d=%s/%d" % (t, v[:20].hex(), struct.unpack("b", v[20:])[0]) for t, v in out) or "-"


def put_named(m, texts, kind):
    mem = m.memory
    dexes, (form, names), labels = NAMED[kind]
    for i, name in enumerate(dexes):
        row = DEXES + 0x510 * i
        mem.put_bytes(row, bytes(0x510))
        mem.write(row + 0x378, 8, I64_MIN if name is None else 1)
        mem.write(row + 0x4A0, 8, SCHEMAS + 0x100 * i)
        if name is not None:
            texts.put(SCHEMAS + 0x100 * i, name)
    R.put_vec(mem, EXCH + OFF_DEXES, DEXES, len(dexes))
    at = EXCH + OFF_NAMES
    if form == "tree":          # values of 0x50 bytes at +0: the node 0x37c4200 walks
        put_name_tree(mem, texts, at, names)
    else:
        shift = 3 if form == "wrap" else 0
        cap = 4 if names else 0
        for i, name in enumerate(names):
            row = NAMES68 + 0x68 * ((shift + i) % 4)
            mem.put_bytes(row, bytes(0x68))
            texts.put(row + 0x18, name)
        for i, v in enumerate((cap, NAMES68 if names else 8, shift, len(names))):
            mem.write(at + 8 * i, 8, v)
    keys = [SENDERS[who] for who, _ in labels]
    hashes = A.put_map(m, EXCH + OFF_LABELS, LABELS, LABELS_CTRL, A.RECORD_HASH, keys)
    if keys and not hashes[0]:
        # one entry still needs its own hash and a table: the arm looks it up
        hashes, mask = A.hash_table(m, A.RECORD_HASH, keys, LABELS_CTRL)
        for i, v in enumerate((LABELS_CTRL, mask, 0, len(keys))):
            mem.write(EXCH + OFF_LABELS + 0x18 + 8 * i, 8, v)
    for i, (who, label) in enumerate(labels):
        row = LABELS + 0x38 * i
        mem.put_bytes(row, bytes(0x38))
        texts.put(row, label)
        mem.write(row + 0x18, 8, hashes[i])
        mem.put_bytes(row + 0x20, SENDERS[who])


def put_name_tree(mem, texts, at, names):
    vals, len_at = NODE
    leaf = NAMES68
    mem.put_bytes(leaf, bytes(0x500))
    for i, name in enumerate(names):
        texts.put(leaf + vals + 0x50 * i, name)
    mem.write(leaf + len_at, 2, len(names))
    for i, v in enumerate((I64_MIN, leaf, 0, len(names))):
        mem.write(at + 8 * i, 8, v)


NODE = (0, 0x456)         # values, length: 0x37c4200


def read_labels(mem):
    at = EXCH + OFF_LABELS
    rows, n = mem.read(at + 8, 8), mem.read(at + 0x10, 8)
    if mem.read(at + 0x30, 8) != n:
        raise X.Halt("label table")
    return [(mem.bytes_at(rows + 0x38 * i + 0x20, 20), text_at(mem, rows + 0x38 * i), mem.read(rows + 0x38 * i + 0x18, 8))
            for i in range(n)]


def show_labels(rows):
    return ",".join("%s=%s" % (who.hex(), label.hex()) for who, label, _ in rows) or "-"


def known(op):
    """The contracts that are set, or the names in use: DEXes (Main as an empty one), then +0x218."""
    k, before = op[0], op[4]
    if k == 6:
        return ",".join("%d=%s" % (t, CONTRACTS[c].hex()) for t, c in SET[before.split("/")[0]].items()) or "-"
    if k == 10:
        dexes, (_form, names), _labels = NAMED[before]
        return ",".join(["=" + (name or "") for name in dexes + names]) or "-"
    return "-"


def argument(op):
    k, _t, _s, arg, _state, _chain = op
    if k == 6:
        name, extra = arg.split("/")
        return "%s/%s" % (CONTRACTS[name].hex(), extra)
    if k == 10:
        return "=" + arg.encode().hex()
    category, description, name, words = ANNOTATIONS[arg]
    return ";".join([category.encode().hex(), description.encode().hex(), "-" if name is None else "=" + name.encode().hex(),
                     ",".join("=" + w.encode().hex() for w in words) or "-"])


def put_state(m, state, op):
    global mem_max
    k, token, sender, arg, before, chain = op
    mem = m.memory
    S.put_state(m, state, (13, token if k != 10 else 0, sender, "-", "-", "-", 0, "-", "-", chain, "ten", "empty"))
    mem_max = mem.bytes_at(0x4679D0, 12)
    texts = Texts(mem, TEXTS)
    count = mem.read(EXCH + 0xB8, 8)
    for i in range(count):
        mem.write(S.rows_at(mem) + ROW * i + 0x80, 8, I64_MIN)
    now = mem.bytes_at(EXCH + 0x60, 12)
    mem.put_bytes(A.ACTION, b"\x5a" * 0x200)
    mem.write(A.ACTION, 8, I64_MIN + k)
    if k == 6:
        contracts, requests, on = before.split("/")
        for t, name in SET[contracts].items():
            row = S.rows_at(mem) + ROW * t
            mem.write(row + 0x12C, 1, 1)
            mem.put_bytes(row + 0x12D, CONTRACTS[name])
        put_requests(mem, *REQUESTS[requests])
        mem.write(EXCH + OFF_SWITCH, 1, int(on))
        name, extra = arg.split("/")
        mem.write(A.ACTION + 8, 8, token)
        mem.put_bytes(A.ACTION + 0x10, CONTRACTS[name] + struct.pack("b", int(extra)))
    elif k == 8:
        put_annotation(mem, A.ACTION, texts, WORDS, ANNOTATIONS[arg])
        mem.write(A.ACTION + 0x60, 8, token)
        if AGES[before] is not None and token < count:
            at = S.rows_at(mem) + ROW * token + 0x80
            put_annotation(mem, at, texts, STORED, ("old", "Old text", "Old", ["w"]))
            mem.put_bytes(at + 0x60, stamp_before(now, AGES[before]))
    else:
        put_named(m, texts, before)
        texts.put(A.ACTION + 8, arg)


ROW_MUTABLE = [(0x80, 0xF0)]
EXCH_MUTABLE = {6: [(OFF_REQUESTS, OFF_REQUESTS + 0x20)], 8: [], 10: [(OFF_LABELS, OFF_LABELS + 0x48)]}


def rest_of(mem, k):
    count = mem.read(EXCH + 0xB8, 8)
    rows = [mem.bytes_at(S.rows_at(mem) + ROW * i, ROW) for i in range(count)]
    return S.outside(mem.bytes_at(EXCH, P.EXCH_SIZE), EXCH_MUTABLE[k]), rows


def run_case(m, state, op):
    k, token = op[0], op[1]
    mem = m.memory
    state.update(alerts=[], event="-", register="-", mode="real", stake="-", stake_tag=0x1A2, price_pairs=[],
                 enable=False, enabled=False, asked_before=0, price=None, stop=False, cancel=[])
    put_state(m, state, op)
    given = mem.bytes_at(A.ACTION, 0x200)
    exch0, rows0 = rest_of(mem, k)
    now = mem.bytes_at(EXCH + 0x60, 12).hex()

    def shown():
        if k == 6:
            return read_requests(mem)
        if k == 8:
            return read_annotation(mem, S.rows_at(mem) + ROW * token + 0x80) if token < len(rows0) else "-"
        return show_labels(read_labels(mem))
    before = shown()
    m.run(A.HANDLER, {X.RDI: P.OUT, X.RSI: A.ACTION, X.RDX: P.ADDR, X.RCX: EXCH})
    kind, tag = mem.read(P.OUT, 1), mem.read(P.OUT + 0x10, 2)
    if kind == 0xE:
        outcome = "done"
    elif kind == 0xF:
        outcome = "%#x" % tag
        if tag == 0xEE:
            outcome += ":" + mem.bytes_at(mem.read(P.OUT + 0x18, 8), mem.read(P.OUT + 0x20, 8)).decode()
    else:
        raise X.Halt("result kind %#x" % kind)
    if mem.bytes_at(A.ACTION, 0x200) != given or state["alerts"]:
        raise X.Halt("the action changed, or an alert")
    exch1, rows1 = rest_of(mem, k)
    if exch1 != exch0 or len(rows1) != len(rows0):
        raise X.Halt("exchange changed")
    for i, (a, b) in enumerate(zip(rows0, rows1)):
        if (a != b) if k != 8 or i != token else S.outside(a, ROW_MUTABLE) != S.outside(b, ROW_MUTABLE):
            raise X.Halt("token row %d changed" % i)
    after = shown()
    if k == 10 and outcome == "done":
        rows = read_labels(mem)
        m.run(A.RECORD_HASH, {X.RDI: mem.read(EXCH + OFF_LABELS + 0x38, 8), X.RSI: mem.read(EXCH + OFF_LABELS + 0x40, 8),
                              X.RDX: P.ADDR})
        if rows[-1][2] != m.regs[X.RAX]:
            raise X.Halt("hash of the new label")
    if outcome != "done" and after != before:
        raise X.Halt("a refusal changed the state")
    return [now, before, outcome, after]


HEADER = ["case", "action", "token", "sender", "argument", "state", "chain", "known", "now", "before", "outcome", "after"]


def table(patches=None):
    _img, m, state = setup(patches)
    rows = []
    for i, op in enumerate(OPS):
        k, token, sender, _arg, before, chain = op
        rows.append([str(i), A.ACTIONS[k], str(token), sender, argument(op), before, str(chain), known(op)] + run_case(m, state, op))
    return rows


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def summary(rows):
    out = {}
    for r in rows:
        by = out.setdefault(r[1], {})
        by[r[10]] = by.get(r[10], 0) + 1
    return {"cases": len(rows), "outcomes": {k: dict(sorted(v.items())) for k, v in out.items()}}


MUTATIONS = [
    ("evm: chain 3 -> 2 (0x2948dd9)", {0x2948DDC: 0x02}),
    ("evm: switch inverted (jne -> je at 0x2948deb)", {0x2948DEC: 0x84}),
    ("evm: contract already set inverted (je -> jne at 0x2c5430f)", {0x2C5430F: 0x75}),
    ("evm: lowest decimals -2 -> -3 (0x2c54323)", {0x2C54324: 0xE9}),
    ("evm: other tokens' contracts unread (jne -> jmp at 0x2c542ed)", {0x2C542ED: 0xEB}),
    ("annotation: category 16 -> 17 (0x3be23e3)", {0x3BE23E6: 0x11}),
    ("annotation: description 0x191 -> 0x190 (0x3be23f7)", {0x3BE23FA: 0x90}),
    ("annotation: name 10 -> 9 (0x3be2524)", {0x3BE2527: 0x09}),
    ("annotation: words 3 -> 2 (0x3be25d0)", {0x3BE25D3: 0x02}),
    ("annotation: equal time refused (jb -> jbe at 0x3c4a4b4)", {0x3C4A4B4: 0x76}),
    ("label: longest 4 -> 3 (0x446ab10)", {0x446AB13: 0xFC}),
    ("label: duplicate test inverted (je -> jne at 0x2c558ea)", {0x2C558EA: 0x75}),
    ("label: own label test inverted (je -> jne at 0x2c5596e)", {0x2C5596E: 0x75}),
]


def self_test():
    base = render(table())
    status = 0
    if base != (HERE / "cases.tsv").read_text(encoding="utf-8"):
        print("cases.tsv differs from a fresh run")
        status = 1
    else:
        print("cases.tsv: %d rows re-derived" % (base.count("\n") - 1))
    for name, patch in MUTATIONS:
        try:
            got = render(table(patch))
            verdict = "changes %d rows" % sum(a != b for a, b in zip(got.splitlines(), base.splitlines())) \
                if got != base else "NO CHANGE"
        except (X.Halt, X.EvidenceError) as exc:
            verdict = "halts (%s)" % exc
        print("patch %s (%s): %s" % (", ".join("%#x=%#04x" % kv for kv in patch.items()), name, verdict))
        if verdict == "NO CHANGE":
            status = 1
    return status


def main(argv=None):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--verify", action="store_true")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    rows = table()
    files = {"cases.tsv": render(rows), "summary.json": json.dumps(summary(rows), indent=1, sort_keys=True) + "\n"}
    if a.write:
        for name, text in files.items():
            (HERE / name).write_text(text, encoding="utf-8")
        print(json.dumps(summary(rows), indent=1, sort_keys=True))
        return 0
    bad = [n for n, t in files.items() if (HERE / n).read_text(encoding="utf-8") != t]
    print("verify:", "ok" if not bad else "differs: " + ", ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
