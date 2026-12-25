#!/usr/bin/env python3
"""RE-004 #3908: spotDeploy's handler 0x2948700, run from node #115 bytes: the admission of all
sixteen actions, and registerSpot to the handler's return.

0x2948700(rdi out, rsi action, rdx sender, rcx exchange) checks, before its jump table 0x5fe5f4:
the switch at exchange +0x42ac, the owner check 0x2c58950, the sender's class (0x2a8a770, byte
+0x3c) against the flags +0x7b8/+0x7b9, and the outcome check 0x2c57b00. A run of an action other
than registerSpot stops at 0x29487c4, the first instruction after the checks ("admitted");
registerSpot runs through 0x2c56940 and 0x2c53850 to the return.

Everything runs from #115 bytes with the machine of RE-004-i3908-spot-pair-registration (which
lists what is served). In addition the LazyLock 0x64fd9b0 (the record of an unknown address) is
served as its constructor 0x3d1e770 leaves it.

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
    "spot_pair_packet", ROOT / "research/work-items/RE-004-i3908-spot-pair-registration/emulate.py")
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)
X, T, P = R.X, R.T, R.P
EXCH, H, M64, I64_MIN = R.EXCH, R.H, R.M64, 1 << 63

HANDLER, ADMITTED = 0x2948700, 0x29487C4
OWNER, CLASS, OUTCOME, CLASSIFY = 0x2C58950, 0x2A8A770, 0x2C57B00, 0x3C07600
FDES = {HANDLER: 0x29491C7, OWNER: 0x2C58C62, CLASS: 0x2A8A8DF, OUTCOME: 0x2C57E81,
        CLASSIFY: 0x3C077A0, 0x3D1E770: 0x3D1E79B}
SLOTS = {0x64E4E38: 0x36C8430, 0x64E4EC8: CLASSIFY, 0x64E71A8: 0x64FD9B0}
RECORD_HASH, TOKEN_HASH = 0x2B6E540, 0x47172C0
ACTION = H + 0x49000
RECORDS, RECORDS_CTRL = H + 0x4A000, H + 0x4AF00
LINKS, LINKS_CTRL, LINK_ROWS, FIXED = H + 0x4B000, H + 0x4B700, H + 0x4B800, H + 0x4BA00
SEEDS = (0x1234567890ABCDEF, 0x0FEDCBA987654321)

# RE-005-node115-spot-deploy/selectors.tsv
ACTIONS = ["registerToken", "registerToken2", "userGenesis", "genesis", "registerSpot", "registerHyperliquidity",
           "requestEvmContract", "setFullName", "setTokenAnnotation", "setDeployerTradingFeeShare",
           "setDeployerLabel", "enableFreezePrivilege", "freezeUser", "revokeFreezePrivilege",
           "enableQuoteToken", "disableQuoteToken"]
# where the action keeps its token (the pair index for registerHyperliquidity)
TOKEN_AT = {2: 0x50, 3: 0x20, 5: 0x48, 6: 8, 7: 0x20, 8: 0x60, 9: 0x20, 11: 8, 12: 8, 13: 8, 14: 8, 15: 8}

# sender classes: "-" no record at all, a digit is the sender's only record, "hash" has U 3, V 0,
# W 4 behind a hash table
CLASSES = {"-": None, **{str(k): k for k in range(6)}, "hash": {"U": 3, "V": 0, "W": 4}}
# outcome sets: fixed tokens (+0x290), token -> outcome (+0xd8), outcome records (+0x168)
OUTCOMES = {
    "-": ([], {}, []),
    "fixed": ([2, 8], {}, []),
    "link": ([], {2: 7}, [7]),
    "dangling": ([], {2: 7}, [6]),
    "bare": ([], {2: 7}, []),
    "links": ([4], {3: 7, 8: 9}, [7]),
    "quote": ([6], {}, []),                     # the quote token of pair 2, HQ/EQ
}
TOKENS = list(range(len(R.TOKENS))) + [999]
SPOTS = [0, 1, 2, 3, 4, 9999, 10000, 0xCCCCCCCCCCCCCCB, 0xCCCCCCCCCCCCCCC, M64]
OTHERS = [k for k in range(16) if k not in (0, 1, 4, 10)]


def params(k, tokens):
    if k in (0, 1, 10):
        return [(0, 0)]
    if k == 5:
        return [(s, 0) for s in SPOTS]
    return [(t, 0) for t in tokens]


PLAIN = ("three", "0", "00", "-", "-")
# (action, a, b, sender, universe, switch, flags, class, outcomes, auction)
OPS = [(k, a, b, s, *PLAIN, "open") for k in range(16) if k != 4 for a, b in params(k, TOKENS) for s in R.SENDERS]
OPS += [(4, a, b, s, *PLAIN, "open") for a in TOKENS for b in TOKENS for s in R.SENDERS]
OPS += [(k, a, b, s, "three", sw, fl, c, "-", "open") for k, a, b in ((4, 3, 0), (4, 0, 999), (11, 2, 0), (10, 0, 0))
        for s in ("U", "V", "W") for sw in "01" for fl in ("00", "01", "10", "11") for c in CLASSES]
OPS += [(k, a, b, "U", "three", "0", "00", "-", o, "open") for o in OUTCOMES for k in OTHERS + [0, 1, 10]
        for a, b in params(k, (2, 3, 6))]
OPS += [(4, a, b, s, "three", "0", "00", c, o, "open") for o in OUTCOMES
        for a, b in ((3, 0), (3, 8), (2, 8), (8, 2), (4, 0), (2, 999), (999, 2)) for s in ("U", "V") for c in ("-", "3")]
OPS += [(5, a, 0, s, "wild", "0", "00", "-", o, "open") for a in (2, 3, 4) for s in R.SENDERS for o in ("-", "links")]
OPS += [(5, a, 0, s, "long", "0", "00", "-", "-", "open") for a in (9999, 10000, 10001) for s in R.SENDERS]
OPS += [(5, 2, 0, s, *PLAIN[:4], o, "open") for o in OUTCOMES for s in "ZW"]
OPS += [(4, a, b, "U", *PLAIN, "open") for a, b in ((999, 1000), (1000, 999))]
OPS += [(4, 2, 8, s, "three", "0", "00", "-", "-", a) for s in R.SENDERS for a in R.AUCTIONS]


class Admitted(Exception):
    pass


def setup(patches=None):
    img, m, state = R.setup(patches)
    rel = img.relative()
    for start, end in FDES.items():
        assert img.exact_fde(start)[1] == end, hex(start)
    for slot, target in SLOTS.items():
        assert rel[slot] == target, hex(slot)
    mem = m.memory
    mem.statics[0x64FD9F0] = 0
    for i, word in enumerate((0, 0, 0, 0, 0, 0, 0xF6401A)):
        mem.statics[0x64FD9B0 + 8 * i] = word
    mem.statics[0x64FD9EC] = 0                  # +0x3c: class 0
    inner = m.step

    def step(row):
        if row.va == ADMITTED and state["stop"]:
            raise Admitted()
        return inner(row)
    m.step = step
    return img, m, state


def hash_table(m, function, keys, at):
    """A hashbrown table over the entries' indices, hashed by the target's own function."""
    hashes = []
    for key in keys:
        if isinstance(key, bytes):
            m.memory.put_bytes(R.STAMP + 0x40, key)
            key = R.STAMP + 0x40
        m.run(function, {X.RDI: SEEDS[0], X.RSI: SEEDS[1], X.RDX: key})
        hashes.append(m.regs[X.RAX])
    buckets = T.buckets_for(len(keys))
    control, slots = T.table_model(hashes, buckets)
    m.memory.put_bytes(at, bytes(control))
    for slot, index in slots.items():
        m.memory.write(at - 8 * (slot + 1), 8, index)
    return hashes, buckets - 1


def put_map(m, base, entries, ctrl_at, function, keys):
    hashes, ctrl, mask = [0] * len(keys), T.EMPTY_GROUP, 0
    if len(keys) > 1:
        hashes, mask = hash_table(m, function, keys, ctrl_at)
        ctrl = ctrl_at
    for i, v in enumerate((len(keys), entries if keys else 8, len(keys), ctrl, mask, 0, len(keys), *SEEDS)):
        m.memory.write(base + 8 * i, 8, v)
    return hashes


def put_gate(m, op):
    """The fields the admission reads, over the pair packet's exchange."""
    _k, _a, _b, sender, universe, switch, flags, klass, outcomes, _auction = op
    mem = m.memory
    mem.write(EXCH + 0x42AC, 1, int(switch))
    mem.write(EXCH + 0x7B8, 1, int(flags[0]))
    mem.write(EXCH + 0x7B9, 1, int(flags[1]))
    rec = CLASSES[klass]
    rec = {} if rec is None else {sender: rec} if isinstance(rec, int) else rec
    put_map(m, EXCH + 0x968, RECORDS, RECORDS_CTRL, RECORD_HASH, [R.SENDERS[w] for w in rec])
    for i, (who, value) in enumerate(rec.items()):
        mem.put_bytes(RECORDS + 0x60 * i, bytes(0x60))
        mem.write(RECORDS + 0x60 * i + 8 + 0x3C, 1, value)
        mem.put_bytes(RECORDS + 0x60 * i + 0x48, R.SENDERS[who])
    fixed, links, rows = OUTCOMES[outcomes]
    hashes = put_map(m, EXCH + 0xD8, LINKS, LINKS_CTRL, TOKEN_HASH, list(links))
    for i, (token, outcome) in enumerate(links.items()):
        mem.put_bytes(LINKS + 24 * i, struct.pack("<QQQ", hashes[i], token, outcome))
    mem.put_bytes(LINK_ROWS, bytes(0xA0))
    if rows:
        mem.write(LINK_ROWS + 0x98, 8, rows[0])
    mem.write(EXCH + 0x170, 8, LINK_ROWS)
    mem.write(EXCH + 0x178, 8, len(rows))
    if fixed:
        leaf = bytearray(0x68)
        for i, key in enumerate(fixed):
            struct.pack_into("<Q", leaf, 8 + 8 * i, key)
        struct.pack_into("<H", leaf, 0x62, len(fixed))
        mem.put_bytes(FIXED, bytes(leaf))
        mem.write(EXCH + 0x290, 8, FIXED)
    if universe == "wild":                      # a pair whose base is past the token rows
        mem.put_bytes(R.PAIRS + 32 * 3, struct.pack("<QQQQ", 999, 0, 0x55, 0x66))
        mem.write(EXCH + 0xA0, 8, 4)
    elif universe == "long":                    # 10,001 pairs; only 9,999 (AQ's) is asked for
        mem.put_bytes(R.PAIRS + 32 * 9999, struct.pack("<QQQQ", 2, 0, 0x55, 0x66))
        mem.write(EXCH + 0xA0, 8, 10001)


def put_action(mem, k, a, b):
    """Only what the checks and the registerSpot arm may read; the rest is a filler."""
    mem.put_bytes(ACTION, b"\x5a" * 0x100)
    mem.write(ACTION, 8, 3 if k == 8 else I64_MIN + k)      # setTokenAnnotation: a capacity
    if k == 4:
        mem.put_bytes(ACTION + 8, struct.pack("<QQ", a, b))
    elif k in TOKEN_AT:
        mem.write(ACTION + TOKEN_AT[k], 8, a)


def outcome_of(mem, k):
    kind = mem.read(P.OUT, 1)
    if kind == 9:
        return "pair:%d" % mem.read(P.OUT + 8, 8)
    if kind != 0xF:
        raise X.Halt("result kind %#x" % kind)
    tag = mem.read(P.OUT + 0x10, 2)
    word, count = mem.read(P.OUT + 0x18, 8), mem.read(P.OUT + 0x20, 8)
    if tag in (0xEE, 0x191):
        return "%#x:%s" % (tag, mem.bytes_at(word, count).decode())
    if tag in (0x66, 0x154) or (tag == 0xFA and k == 4):        # the owner check writes no index with 0xfa
        return "%#x:%d" % (tag, word)
    return "%#x" % tag


def run_case(img, m, state, op):
    k, a, b, sender, _universe, _switch, _flags, _klass, _outcomes, auction = op
    mem = m.memory
    state.update(alerts=[], event="-", register="-", mode="real", stake="-", stake_tag=0x1A2, price_pairs=[],
                 enable=False, enabled=False, asked_before=0, price=None, stop=False)
    mem.reset(R.SCRATCH)
    state["bump"] = P.BUMP
    R.put_spot_state(mem, "three", "some")
    R.put_common(m, auction, "third", "rich", "empty")
    put_gate(m, op)
    mem.put_bytes(P.ADDR, R.SENDERS[sender])
    put_action(mem, k, a, b)
    given = mem.bytes_at(ACTION, 0x100)
    when = mem.bytes_at(EXCH + 0x60, 12)
    before, block = R.snapshot(mem), mem.bytes_at(EXCH, P.EXCH_SIZE)
    state["stop"] = k != 4
    try:
        m.run(HANDLER, {X.RDI: P.OUT, X.RSI: ACTION, X.RDX: P.ADDR, X.RCX: EXCH})
        outcome = outcome_of(mem, k)
    except X.Panicked as exc:
        return ["panic:" + str(exc)] + ["-"] * 7
    except Admitted:
        outcome = "admitted"
    if mem.bytes_at(ACTION, 0x100) != given:
        raise X.Halt("the action changed")
    after = mem.bytes_at(EXCH, P.EXCH_SIZE)
    if k != 4 and after != block:
        raise X.Halt("the checks changed the exchange")
    for at in range(P.EXCH_SIZE):
        if block[at] != after[at] and not any(lo <= at < hi for lo, hi in R.MUTABLE):
            raise X.Halt("exchange +%#x changed" % at)
    return [outcome, *R.changes(img, before, R.snapshot(mem), when), state["event"]]


HEADER = ["case", "action", "a", "b", "sender", "universe", "switch", "flags", "class", "outcomes", "auction",
          "outcome", "new_pairs", "listed", "new_books", "auction_after", "wallets_after", "fees_after", "event"]


def table(patches=None):
    img, m, state = setup(patches)
    return [[str(i), ACTIONS[op[0]], *map(str, op[1:]), *run_case(img, m, state, op)] for i, op in enumerate(OPS)]


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def fixtures_table():
    lines = ["class\trecords"]
    for name, rec in CLASSES.items():
        text = "-" if rec is None else "sender=%d" % rec if isinstance(rec, int) else \
            ",".join("%s=%d" % kv for kv in rec.items())
        lines.append("%s\t%s" % (name, text))
    lines += ["", "outcomes\tfixed\tlinks\toutcome_rows"]
    for name, (fixed, links, rows) in OUTCOMES.items():
        lines.append("\t".join([name, ",".join(map(str, fixed)) or "-",
                                ",".join("%d=%d" % kv for kv in links.items()) or "-", ",".join(map(str, rows)) or "-"]))
    return "\n".join(lines) + "\n"


def summary(rows):
    out = {}
    for r in rows:
        by = out.setdefault(r[1], {})
        key = "pair" if r[11].startswith("pair:") else r[11].split(":")[0] if r[11][:4] in ("0x66", "0x15", "0xfa") else r[11]
        by[key] = by.get(key, 0) + 1
    return {"cases": len(rows), "outcomes": {k: dict(sorted(v.items())) for k, v in out.items()}}


MUTATIONS = [
    ("switch test inverted (jne -> je at 0x2948734)", {0x2948735: 0x84}),
    ("owner answer compared with 0xef (0x2948758)", {0x2948759: 0xEF, 0x294875A: 0x00}),
    ("class 4 test against 3 (0x2948777)", {0x2948778: 0x03}),
    ("flag +0x7b8 must be 0 (0x294877f)", {0x2948786: 0x00}),
    ("classes below 4 pass (0x294878e)", {0x294878F: 0x04}),
    ("token bound inverted (jae -> jb at 0x2c589c8)", {0x2C589C8: 0x72}),
    ("validator answer inverted (jne -> je at 0x2c589e0)", {0x2C589E0: 0x74}),
    ("deployer flag tested against 0 (0x2c58a6b)", {0x2C58A72: 0x00}),
    ("pair bound 9999 -> 10000 (0x2c58b94)", {0x2C58B97: 0x10}),
    ("label: deployer flag tested against 0 (0x2c58b49)", {0x2C58B4C: 0x00}),
    ("outcome class ignored (je -> jmp at 0x2c57c14)", {0x2C57C14: 0xEB}),
    ("only the pair's base is checked (0x2c57c96: +0x18 -> +0x10)", {0x2C57C99: 0x10}),
]


def self_test():
    base = render(table())
    status = 0
    if base != (HERE / "cases.tsv").read_text():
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
    files = {"cases.tsv": render(rows), "states.tsv": fixtures_table(),
             "summary.json": json.dumps(summary(rows), indent=1, sort_keys=True) + "\n"}
    if a.write:
        for name, text in files.items():
            (HERE / name).write_text(text)
        print(json.dumps(summary(rows), indent=1, sort_keys=True))
        return 0
    bad = [n for n, t in files.items() if (HERE / n).read_text() != t]
    print("verify:", "ok" if not bad else "differs: " + ", ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
