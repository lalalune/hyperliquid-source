#!/usr/bin/env python3
"""RE-004 #3908: spotDeploy's userGenesis arm 0x2948b01, run from node #115 bytes to the handler's
return: the list limits, the limit on users and anchor tokens, the vault and sub-account check, the
amounts, and the staged genesis they leave (exchange +0x570).

  handler 0x2948700 -> 0x3bfa810 (token before its genesis)
                    -> 0x2c55a20 -> 0x3bf9590 (at most 10,000 users and 2 tokens, not for address 0)
                                 -> 0x3bfa400 (blacklist rules)
                                 -> 0x3bfb650 (the share of each existing token, tried on its holders)
                                 -> 0x3bf9360 (users), 0x3bfbef0 (existing tokens), 0x3bfc380 (blacklist)

The machine and exchange are those of RE-004-i3908-spot-deploy-admission, the genesis states those of
RE-004-i3908-spot-genesis. The Once 0x64f01d8 is set to complete (0), so its initializer is not run.

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "spot_genesis", ROOT / "research/work-items/RE-004-i3908-spot-genesis/emulate.py")
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)
A, R, X, P = G.A, G.R, G.X, G.P
EXCH, H, I64_MIN = G.EXCH, G.H, G.I64_MIN
words, ring = G.words, G.ring

FDES = {0x2C55A20: 0x2C56806, 0x3BF9590: 0x3BF9D0E, 0x3BFA400: 0x3BFA80F, 0x3BF9360: 0x3BF958B, 0x3BFBEF0: 0x3BFC0F5,
        0x3BFC380: 0x3BFC7E0, 0x43BBE20: 0x43BBE84}
SLOTS = {0x64E7D20: 0x3BF9590, 0x64E7D28: 0x3BFA400, 0x64E7D38: 0x3BF9360, 0x64E7D40: 0x3BFBEF0, 0x64E7D48: 0x3BFC380,
         0x64E6690: 0x43BBE20}
ONCE = 0x64F01D8
VAULT_LEAF, SUB_BUF = H + 0x4E800, H + 0x4F200
LISTS = H + 0x200000                    # the action's three lists and their texts
STAGED = H + 0x340000
OFF_VAULTS, OFF_SUBS = 0xA18, 0x3CA0

NAMES = dict(G.NAMES)
MANY = {"u%d" % i: struct.pack(">I", 0x70000000 + i) + bytes([0x77]) * 16 for i in range(10_002)}
ADDR = {**R.SENDERS, **MANY}
NAMES.update({v: k for k, v in MANY.items()})
S = G.S

# staged: users, existing tokens, blacklist
STAGES = {
    "-": None,
    "empty": ({}, {}, []),
    "some": ({"U": 5, "HL": 7}, {1: 9}, []),
    "two": ({"U": 5}, {1: 9, 4: 3}, []),
    "black": ({"U": 5, "V": 6}, {1: 9}, ["B", "N1"]),
    "both": ({"U": 5, "B": 6}, {}, ["B"]),
    "full": ({"u%d" % i: 1 for i in range(9_999)}, {}, []),
}
BASE = dict(token=2, sender="U", users=(), existing=(), black=None, staged="some", supplies="some", vault="-", sub="-", chain=0,
            wallets="holders", native="-", delegated="-")


def case(**kw):
    return {**BASE, **kw}


TEXTS = ["", "+", "-", "0", "+12", "-1", "007", "1.0", "x", "18446744073709551615", "18446744073709551616", "9" * 40,
         "0" * 99 + "8", "0" * 100 + "8", "1 ", "99999999999999999", "9999999999999999"]
USERS = [(), (("U", "11"),), (("A", "1"), ("C", "2")), (("U", "0"),), (("A", "1"), ("A", "3")), (("HL", "4"), ("U", "5"), ("Z", "6")),
         (("B", "8"),), (("N1", "8"), ("A", "2"))]
EXISTING = [(), ((1, "21"),), ((4, "22"),), ((1, "0"), (4, "7")), ((4, "1"), (4, "2")), ((1, "1"), (4, "2"), (1, "3")), ((3, "1"),), ((99, "1"),),
            ((4, "1"), (99, "1")), ((0, "5"),), ((2, "5"),)]
BLACK = [None, (), (("U", 1),), (("U", 0),), (("B", 0), ("A", 1), ("HL", 1)), (("N1", 0), ("N1", 1), ("N2", 0)), (("V", 1), ("V", 0))]
CASES = [case(users=u, existing=e, staged=s) for u in USERS for e in EXISTING for s in ("-", "some", "black")]
CASES += [case(users=u, existing=e, staged="two") for u in USERS[:3] for e in EXISTING]
CASES += [case(black=b, staged=s, users=u, existing=e, chain=c) for b in BLACK for s in list(STAGES)[:-1]
          for u, e in (((), ()), (USERS[1], ()), ((), EXISTING[1])) for c in (0, 3)]
CASES += [case(users=(("A", t),)) for t in TEXTS] + [case(existing=((1, t),)) for t in TEXTS]
CASES += [case(users=(("A", a), ("C", b)), existing=((e, c),)) for a, b in (("x", "1"), ("1", "x"), ("1", "0" * 101)) for e in (1, 3) for c in ("1", "")]
CASES += [case(users=u, vault=v, sub=s, existing=e) for u in USERS[1:6] for v, s in (("A", "-"), ("-", "A"), ("U", "Z"), ("C", "U"), ("W", "W"))
          for e in ((), ((99, "1"),), ((3, "x"),))]
CASES += [case(token=t, sender=s, users=u, existing=e, staged="-", supplies=z) for t, s in ((0, "W"), (1, "W"), (3, "U"), (4, "V"), (5, "W"), (5, "U"), (999, "U"))
          for u, e in ((USERS[2], EXISTING[1]), ((), EXISTING[5]), ((), ())) for z in ("some", "-")]
CASES += [case(token=5, sender="Z", users=u, existing=e, staged="-") for u in (USERS[2], ()) for e in (EXISTING[1], EXISTING[5])]
CASES += [case(black=tuple(("u%d" % i, 1) for i in range(n)), staged="black") for n in (3, 40)]
CASES += [case(black=tuple(("u%d" % i, 0) for i in range(n)), staged="black") for n in (1_000, 1_001, 10_000, 10_001)]
CASES += [case(users=tuple(("u%d" % i, str(i)) for i in range(n)), staged=s) for n in (30, 61) for s in ("-", "some")]
CASES += [case(users=(("A", "1"),) * n, existing=((1, "1"),) * k) for n, k in ((10_001, 0), (0, 10_000), (0, 10_001))]
CASES += [case(existing=e, staged=s, wallets=w, native=n, delegated=d) for e in (EXISTING[1], EXISTING[2], EXISTING[4], ((1, "3000000"),), ((1, str(S)), (4, str(S))))
          for s in ("-", "black") for w in ("none", "ties", "dust", "holders") for n in ("-", "1") for d in ("-", "some")]
# the limit counts staged and new users together, without ff..ff; token 3 then answers instead of a write
CASES += [case(users=tuple((w, "1") for w in ws), existing=((3, "1"),), staged="full")
          for ws in ((), ("u9999",), ("u9999", "u5"), ("u9999", "HL"), ("u9999", "u10000"))]
_rng = random.Random(55)
for _ in range(80):
    _who = ["U", "V", "Z", "W", "HL", "A", "B", "C", "N0", "N1", "N2", "N3"]
    CASES.append(case(users=tuple((_rng.choice(_who), str(_rng.randrange(1 << _rng.randint(1, 64)))) for _j in range(_rng.randint(0, 9))),
                      existing=tuple((_rng.choice((1, 4, 1, 4, 2)), str(_rng.randrange(1 << 60))) for _j in range(_rng.randint(0, 2))),
                      staged=_rng.choice(list(STAGES)[:-1])))
    CASES.append(case(black=tuple((_rng.choice(_who), _rng.randint(0, 1)) for _j in range(_rng.randint(0, 12))), staged=_rng.choice(list(STAGES)[:-1])))


def setup(patches=None):
    img, m, state = G.setup(patches)
    rel = img.relative()
    for start, end in FDES.items():
        assert img.exact_fde(start)[1] == end, hex(start)
    for slot, target in SLOTS.items():
        assert rel[slot] == target, hex(slot)
    m.memory.statics[ONCE] = 0
    m.step_limit = 60_000_000             # the 10,000 staged users
    m.real = R.Text(img, frozenset(m.slots) | frozenset(m.calls))
    return img, m, state


def put_state(m, state, c):
    mem = m.memory
    mem.reset()
    G.put_state(m, state, {**G.BASE, "token": c["token"], "sender": c["sender"], "genesis": "-", "wallets": c["wallets"],
                           "native": c["native"], "delegated": c["delegated"],
                           "supplies": c["supplies"], "chain": c["chain"]})
    # the staged genesis, 0x58 bytes: users, existing tokens, blacklist
    if STAGES[c["staged"]] is not None:
        users, existing, blocked = STAGES[c["staged"]]
        ring(mem, EXCH + G.OFF_GENESIS, STAGED, [words(2) + bytes(0x58)])
        entry = STAGED + 8
        ring(mem, entry, STAGED + 0x200, [a + bytes(4) + words(v) for a, v in sorted((ADDR[w], v) for w, v in users.items())])
        ring(mem, entry + 0x20, STAGED + 0x80, [words(*kv) for kv in sorted(existing.items())])
        if blocked:
            leaf = bytearray(0xE8)
            for i, a in enumerate(sorted(ADDR[w] for w in blocked)):
                leaf[8 + 20 * i:28 + 20 * i] = a
            struct.pack_into("<H", leaf, 0xE6, len(blocked))
            mem.put_bytes(STAGED + 0x100, bytes(leaf))
            mem.put_bytes(entry + 0x40, words(STAGED + 0x100, 0, len(blocked)))
    # vaults, a B-tree; sub-accounts, an index map of which one entry is read without hashing
    if c["vault"] != "-":
        leaf = bytearray(0x8D0)
        leaf[0x7F0:0x7F0 + 20] = ADDR[c["vault"]]
        struct.pack_into("<H", leaf, 0x8CE, 1)
        mem.put_bytes(VAULT_LEAF, bytes(leaf))
        mem.put_bytes(EXCH + OFF_VAULTS, words(I64_MIN, VAULT_LEAF, 0, 1))
    else:
        mem.put_bytes(EXCH + OFF_VAULTS, words(I64_MIN, 0, 0, 0))
    if c["sub"] != "-":
        mem.put_bytes(SUB_BUF, words(0) + ADDR[c["sub"]] + bytes(0x40))
    mem.put_bytes(EXCH + OFF_SUBS, words(1, SUB_BUF, 1) if c["sub"] != "-" else words(0, 8, 0))
    # the action
    heap = LISTS + 0xD0000
    texts = b""

    def text(t):
        nonlocal texts
        at = heap + len(texts)
        texts += t.encode()
        return words(len(t), at if t else 1, len(t))
    users = b"".join(ADDR[w] + bytes(4) + text(t) for w, t in c["users"])
    existing = b"".join(words(t) + text(v) for t, v in c["existing"])
    black = b"".join(ADDR[w] + bytes([f]) for w, f in c["black"] or ())
    mem.put_bytes(A.ACTION, b"\x5a" * 0x200)
    mem.write(A.ACTION, 8, I64_MIN + 2)
    for off, at, data, n in ((8, LISTS, users, len(c["users"])), (0x20, LISTS + 0x80000, existing, len(c["existing"])),
                             (0x38, LISTS + 0xF0000, black, len(c["black"] or ()))):
        if data:
            mem.put_bytes(at, data)
        mem.put_bytes(A.ACTION + off, words(n, at if data else 8, n))
    if texts:
        mem.put_bytes(heap, texts)
    if c["black"] is None:
        mem.write(A.ACTION + 0x38, 8, I64_MIN)
    mem.write(A.ACTION + 0x50, 8, c["token"])


def rows_of(mem, at, stride):
    cap, ptr, head, n = (mem.read(at + 8 * i, 8) for i in range(4))
    if cap == I64_MIN:
        raise X.Halt("a tree map")
    return [mem.bytes_at(ptr + stride * ((head + i) % cap), stride) for i in range(n)]


def set_of(mem, node, height):
    n, out = mem.read(node + 0xE6, 2), []
    for i in range(n + 1):
        if height:
            out += set_of(mem, mem.read(node + 0xE8 + 8 * i, 8), height - 1)
        if i < n:
            out.append(NAMES[mem.bytes_at(node + 8 + 20 * i, 20)])
    return out


def show_staged(mem):
    out = []
    for row in rows_of(mem, EXCH + G.OFF_GENESIS, 0x60):
        # the row's own address is needed for the nested maps
        out.append(struct.unpack_from("<Q", row)[0])
    cap, ptr, head, n = (mem.read(EXCH + G.OFF_GENESIS + 8 * i, 8) for i in range(4))
    shown = []
    for i in range(n):
        at = ptr + 0x60 * ((head + i) % cap)
        users = ["%s=%d" % (NAMES[r[:20]], struct.unpack_from("<Q", r, 24)[0]) for r in rows_of(mem, at + 8, 32)]
        existing = ["%d=%d" % struct.unpack("<QQ", r) for r in rows_of(mem, at + 0x28, 16)]
        root, height, count = (mem.read(at + 0x48 + 8 * j, 8) for j in range(3))
        blocked = set_of(mem, root, height) if root else []
        if len(blocked) != count:
            raise X.Halt("blacklist length")
        shown.append("%d:%s|%s|%s" % (out[i], ",".join(users) or "-", ",".join(existing) or "-", ",".join(blocked) or "-"))
    text = ";".join(shown) or "-"
    return text if len(text) < 5_000 else "%d:%s" % (len(text), hashlib.sha256(text.encode()).hexdigest())


def rest_of(mem):
    data = bytearray(mem.bytes_at(EXCH, P.EXCH_SIZE))
    data[G.OFF_GENESIS:G.OFF_GENESIS + 0x20] = bytes(0x20)
    rows, n = mem.read(EXCH + 0xB0, 8), mem.read(EXCH + 0xB8, 8)
    return bytes(data), mem.bytes_at(rows, R.ROW * n)


def run_case(m, state, c):
    mem = m.memory
    state.update(alerts=[], event="-", register="-", mode="real", stake="-", stake_tag=0x1A2, price_pairs=[],
                 enable=False, enabled=False, asked_before=0, price=None, stop=False, events=[])
    put_state(m, state, c)
    before, given, staged = rest_of(mem), mem.bytes_at(A.ACTION, 0x200), show_staged(mem)
    try:
        m.run(A.HANDLER, {X.RDI: P.OUT, X.RSI: A.ACTION, X.RDX: P.ADDR, X.RCX: EXCH})
    except X.Panicked as exc:
        return ["panic:" + str(exc), "-"]
    kind, tag = mem.read(P.OUT, 1), mem.read(P.OUT + 0x10, 2)
    if kind == 0xE:
        outcome = "done"
    elif kind != 0xF:
        raise X.Halt("result kind %#x" % kind)
    elif tag == 0xBC:
        outcome = "0xbc:%d" % mem.read(P.OUT + 0x12, 1)
    elif tag in (0xEE, 0xF9) or tag == 0xFA and mem.read(P.OUT + 0x18, 8) == 0x60E766:
        outcome = "%#x:%s" % (tag, mem.bytes_at(mem.read(P.OUT + 0x18, 8), mem.read(P.OUT + 0x20, 8)).decode())
    else:
        outcome = "%#x" % tag
    after = show_staged(mem)
    if rest_of(mem) != before or mem.bytes_at(A.ACTION, 0x200) != given or state["alerts"] or state["events"]:
        raise X.Halt("something else changed")
    if outcome != "done" and after != staged:
        raise X.Halt("a refusal staged something")
    return [outcome, after]


KEYS = list(BASE)
HEADER = ["case", *KEYS, "outcome", "staged_after"]


def packed(rows, show):
    """Long lists that repeat or count up are written as first*count or first..count."""
    if len(rows) >= 1_000:
        same = all(r == rows[0] for r in rows)
        return "%s%s%d" % (show(rows[0]), "*" if same else "..", len(rows))
    return ",".join(map(show, rows)) or "-"


def inputs(c):
    def pair(kv):
        return "%s=%s" % (kv[0], kv[1].encode().hex())
    stage = STAGES[c["staged"]]
    if stage and len(stage[0]) > 1_000:
        stage = ({"u0=1..%d" % len(stage[0]): ""}, *stage[1:])
    out = {**c, "users": packed(c["users"], pair), "existing": packed(c["existing"], pair),
           "black": "-" if c["black"] is None else "+" + packed(c["black"], lambda kv: "%s=%d" % kv),
           "supplies": G.pairs(G.SUPPLIES[c["supplies"]]), "wallets": R.show_wallets(G.HOLD[c["wallets"]]),
           "delegated": ";".join("%s:%s" % (w, "+".join(map(str, a)) or "0") for w, a in G.DELEGATED[c["delegated"]].items()) or "-",
           "staged": "-" if stage is None else "|".join((G.pairs(stage[0]).rstrip("="), G.pairs(stage[1]), ",".join(stage[2]) or "-"))}
    return [str(out[k]) for k in KEYS]


def table(patches=None, cases=None):
    _img, m, state = setup(patches)
    return [[str(i), *inputs(c), *run_case(m, state, c)] for i, c in enumerate(CASES if cases is None else cases)]


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def summary(rows):
    out = {}
    for r in rows:
        out[r[-2]] = out.get(r[-2], 0) + 1
    return {"cases": len(rows), "outcomes": dict(sorted(out.items()))}


MUTATIONS = [
    ("blacklist refused on chain 3 -> 0 (0x2948b37)", {0x2948B3E: 0x00}),
    ("at most 10,000 -> 10,001 users in a request (0x2948b4a)", {0x2948B4D: 0x11}),
    ("address 0 is limited too (je -> nop at 0x2c55a9b)", {0x2C55A9B: 0x90, 0x2C55A9C: 0x90}),
    ("under 3 -> 4 existing tokens in a request (0x3bf95b9)", {0x3BF95C1: 0x04}),
    ("at most 2 -> 3 tokens with the staged ones (0x3bf9b74)", {0x3BF9B7C: 0x03}),
    ("10,000 -> 9,999 users with the staged ones (0x3bf9a59)", {0x3BF9A5E: 0x0F}),
    ("1,000 -> 999 blacklist updates (0x3bfa429)", {0x3BFA42D: 0xE7}),
    ("other sub-accounts refused instead (jne -> je at 0x2c55ea6)", {0x2C55EA7: 0x84}),
    ("vault found -> not found (jmp -> to the next user at 0x2c55dea: test eax,eax -> test esp,esp)", {0x2C55DEB: 0xE4}),
    ("blacklist flag inverted (je -> jne at 0x3bfc440)", {0x3BFC440: 0x75}),
    ("the share is tried with a smallest part of 2 lots (0x3bfbc5b)", {0x3BFBC5C: 0x02}),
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
    files = {"cases.tsv": render(rows), "summary.json": json.dumps(summary(rows), indent=1, sort_keys=True) + "\n"}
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
