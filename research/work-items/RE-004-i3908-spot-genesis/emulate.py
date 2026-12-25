#!/usr/bin/env python3
"""RE-004 #3908: spotDeploy's genesis arm 0x2948bcb, run from node #115 bytes to the handler's
return: the max supply text, the checks of 0x3bf5120, the distribution of the staged balances and
of the shares of existing tokens' holders (0x3bfb650), the start price, balances, supply and events.

  handler 0x2948700 -> 0x3bfa810 (token before its genesis)
                    -> 0x2c52480 -> 0x3bf5120 -> 0x3bf9d10 (staged total)
                                             -> 0x3bfb650 -> 0x3d9ce70 -> 0x38daf80 (holder weights)
                                                          -> 0x3bfd3c0 -> 0x3d5e540
                                             -> 0x46aa2e0 (price), 0x3bfa910 (credit)

The machine and exchange are those of RE-004-i3908-spot-deploy-admission. Served besides: rayon's
thread-local 0x5bbd780, as a worker of a registry of 0 threads, so that 0x3d9ce70 folds the holders
in order without splitting (an indexed parallel collect gives the same rows). The event recorder
0x3fbb2a0 is read, as in the pair packet.

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "spot_deploy_admission", ROOT / "research/work-items/RE-004-i3908-spot-deploy-admission/emulate.py")
A = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(A)
R, X, P = A.R, A.X, A.P
EXCH, H, I64_MIN, ROW, M64 = A.EXCH, A.H, A.I64_MIN, R.ROW, A.M64

FDES = {0x2C52480: 0x2C52D24, 0x3BFA810: 0x3BFA90D, 0x3BF5120: 0x3BF5FB3, 0x3BF9D10: 0x3BFA109, 0x3BFB650: 0x3BFBEEE,
        0x3D9CE70: 0x3D9D15C, 0x3EC09F0: 0x3EC0CF0, 0x38DAF80: 0x38DB206, 0x4221A90: 0x4221C9B, 0x3BFD3C0: 0x3BFDB3C,
        0x3D5E540: 0x3D5E817, 0x46AA2E0: 0x46AA463, 0x3BFA910: 0x3BFAC09, 0x3C4B1A0: 0x3C4B274}
SLOTS = {0x64E6C50: 0x3BFA810, 0x64E7CC0: 0x3BF5120, 0x64E71C8: 0x3BF9D10, 0x64E7D30: 0x3BFB650, 0x64E4ED8: 0x3C4B1A0,
         0x64E7980: 0x4221A90, 0x64E5050: 0x421B2E0}
RAYON_TLS = 0x5BBD780

TEXT = A.ACTION + 0x100
WORKER = H + 0x4C000                    # rayon's thread-local, worker and registry
SUPPLY_BUF, GEN_BUF = H + 0x4C800, H + 0x4D000
LIST_BUF, NAME_BUF = H + 0x4DC00, H + 0x4DD00
DEL_BUF = H + 0x4E000
OFF_GENESIS, OFF_SUPPLY, OFF_DELEGATIONS = 0x570, 0x590, 0xD88 + 0xF0
OFF_CREDITED = 0x610                    # 0x3c003c0: user -> tokens credited
HYPERLIQUIDITY = "HL"
# eight users at most: the pair packet's user fixture
R.SENDERS.update({"HL": b"\xff" * 20, "A": bytes([0x44]) * 20, "B": bytes([0x55]) * 20, "C": bytes([0x10]) + b"\xee" * 19})
# users who only receive
OTHERS = {"N%d" % i: bytes([0x60 + i]) * 20 for i in range(4)}
R.SENDERS.update(OTHERS)
NAMES = {v: k for k, v in R.SENDERS.items()}
S = 10 ** 14                            # 100M lots of token 2 (2 size decimals, 8 wei decimals)

GEN = {
    "-": None,
    "empty": ({}, {}, []),
    "plain": ({"U": S - S // 100, "HL": S // 100}, {}, []),
    "hl_only": ({"HL": S}, {}, []),
    "hl_short": ({"U": S - S // 100 + 1, "HL": S // 100 - 1}, {}, []),
    "hl_none": ({"U": S}, {}, []),
    "hl_zero": ({"U": S, "HL": 0}, {}, []),
    "many": ({"HL": S // 10, "N0": 1, "N1": 0, "N2": S // 2, "V": S // 4, "U": S - S // 10 - 1 - S // 2 - S // 4}, {}, []),
    "blocked": ({"U": S // 2, "V": S // 4, "HL": S // 4}, {}, ["V", "N1"]),
    "blocked_hl": ({"U": S // 2, "HL": S // 2}, {}, ["HL"]),
    "one": ({"U": S // 2, "HL": S // 10}, {1: S - S // 2 - S // 10}, []),
    "one_blocked": ({"U": S // 2, "HL": S // 10}, {1: S - S // 2 - S // 10}, ["A"]),
    "one_all_blocked": ({"HL": S // 10}, {1: S - S // 10}, ["A", "B", "C", "U", "V", "W", "Z"]),
    "two": ({"HL": S // 10}, {1: S // 2, 4: S - S // 10 - S // 2}, []),
    "only": ({}, {1: S}, []),
    "usdc": ({"HL": S // 10}, {0: S - S // 10}, []),
    "self": ({"HL": S // 10}, {2: S - S // 10}, []),
    "past": ({"HL": S // 10}, {999: S - S // 10}, []),
    "unsupplied": ({"HL": S // 10}, {5: S - S // 10}, []),
    "zero_share": ({"HL": S}, {1: 0}, []),
    "small_share": ({"HL": S - 7}, {1: 7}, []),
    "lots_share": ({"HL": S - 3_000_000}, {1: 3_000_000}, []),
    "overflow": ({"U": M64, "HL": 2}, {}, []),
    "overflow_share": ({"U": M64, "HL": 0}, {1: 2}, []),
    "max": ({"U": M64 - M64 // 100, "HL": M64 // 100}, {}, []),
    "max_share": ({"U": M64 // 2, "HL": M64 // 100}, {1: M64 - M64 // 2 - M64 // 100}, []),
}
MILLION = 10 ** 13                      # the supply of token 1, and its dust 10^7
HOLD = {
    "none": {},
    "holders": {"A": {1: (5 * MILLION // 10, 0, 0)}, "B": {1: (3 * MILLION // 10, 5, 0), 4: (900, 0, 0)},
                "U": {0: (10 ** 9, 0, 0), 1: (10 ** 7, 0, 0)}, "V": {1: (10 ** 7 + 1, 0, 0), 4: (10 ** 9, 0, 0)},
                "HL": {1: (MILLION, 0, 0), 4: (7, 0, 0)}, "C": {4: (10 ** 9, 0, 0)}},
    "ties": {"U": {1: (2 * 10 ** 12, 0, 0)}, "A": {1: (2 * 10 ** 12, 0, 0)}, "C": {1: (2 * 10 ** 12, 0, 0)}},
    "dust": {"A": {1: (10 ** 7, 0, 0)}, "B": {1: (1, 0, 0)}},
    "old": {"U": {2: (5, 1, 0), 1: (10 ** 12, 0, 0)}, "HL": {2: (M64 - 10, 0, 77)}, "A": {2: (10 ** 6, 0, 10 ** 6), 1: (10 ** 9, 0, 0)}},
}
SUPPLIES = {"-": {}, "some": {1: MILLION, 4: 10 ** 9}, "done": {1: MILLION, 2: 5}, "zero": {1: 0, 4: 10 ** 9}, "past": {1: MILLION, 999: 1}}
DELEGATED = {"-": {}, "some": {"A": [3 * 10 ** 12, 10 ** 12], "V": [10 ** 7 + 9], "N0": [10 ** 12], "C": [M64, 1], "B": []}}

# token, sender, supply text, no_hyperliquidity, genesis, wallets, supplies, native token, delegations, chain, name, listed
BASE = dict(token=2, sender="U", text=str(S), no_hl=0, genesis="plain", wallets="holders", supplies="some", native="-",
            delegated="-", chain=3, name="-", listed="1")


def case(**kw):
    return {**BASE, **kw}


CASES = [case(genesis=g, no_hl=h, wallets=w) for g in GEN for h in (0, 1) for w in ("holders", "none", "ties", "old")]
CASES += [case(genesis=g, chain=c, no_hl=h) for g in ("hl_short", "hl_none", "hl_zero") for c in (0, 1, 2) for h in (0, 1)]
CASES += [case(genesis=g, name=n) for g in ("hl_short", "hl_none", "plain") for n in ("HYPE", "HYPX", "HYPER", "HYP", "hype")]
CASES += [case(text=t, genesis=g) for g in ("plain", "-", "max") for t in (
    "", "+", "-", "0", "-0", "+%d" % S, "-%d" % S, "%d.0" % S, "1e14", " %d" % S, "%d " % S, "0" * 20 + str(S), "0" * 86 + str(S),
    "0" * 85 + str(S), str(S - 1), str(S + 1), str(S // 10), str(M64), str(M64 + 1), "9" * 16, "9" * 17, "9" * 40, "12345678901234x",
    "123456789012345678x", "1844674407370955161x", "++1", "_1", "1_0", "\u0661")]
CASES += [case(genesis=g, supplies=s, wallets=w) for g in ("one", "two", "past", "usdc", "plain") for s in SUPPLIES for w in ("holders", "dust")]
CASES += [case(genesis=g, native=n, delegated=d, wallets=w) for g in ("one", "two", "plain") for n in ("-", "1", "4", "2")
          for d in DELEGATED for w in ("holders", "ties")]
CASES += [case(listed=v, genesis=g) for v in ("-", "1,0,2", "0,1", "2", "1,3") for g in ("plain", "hl_none")]
for _t, _s, _min in ((0, "W", 10 ** 8), (1, "W", 10 ** 13), (3, "U", 10 ** 13), (4, "V", 10 ** 14), (6, "U", 10 ** 8), (7, "U", 10 ** 8),
                     (8, "W", M64), (9, "W", M64)):
    GEN["t%d" % _t] = ({"N0": _min - _min // 50, "HL": _min // 50}, {}, [])
    GEN["b%d" % _t] = ({"N0": 10 ** 18 - 10 ** 17, "HL": 10 ** 17}, {}, [])
    CASES += [case(token=_t, sender=_s, text=str(_min + d), genesis="t%d" % _t, supplies="-") for d in (-1, 0)]
    CASES += [case(token=_t, sender=_s, text=str(10 ** 18), genesis="b%d" % _t, supplies="-")]
CASES += [case(sender="V"), case(token=999)]
_rng = random.Random(3908)
for _i in range(160):                   # holders, shares and supplies at random; ties and dust included
    _who = _rng.sample(["U", "V", "Z", "W", "HL", "A", "B", "C"], _rng.randint(1, 8))
    _sup = _rng.choice((10 ** 6, 10 ** 9, 10 ** 13, 2 ** 53 + 1, 2 ** 63 + 12345, M64))
    _bits = _sup.bit_length()
    _pool = [_rng.randrange(1 << _rng.randint(1, _bits)) for _ in range(3)]
    HOLD["r%d" % _i] = {w: {1: (_rng.choice(_pool + [_rng.randrange(1 << _rng.randint(1, _bits))]), 0, 0)} for w in _who}
    SUPPLIES["r%d" % _i] = {1: _sup}
    _total = _rng.choice((S, S + 1, 3 * S + 77, 2 ** 60 + 3, M64))
    _share = _rng.choice((10 ** 6 * _rng.randint(1, 9), _total // 3, _total - _total // 100 - 1))
    _direct = {"HL": _total - _share} if _rng.random() < .5 else {"HL": (_total - _share) // 2, "A": _total - _share - (_total - _share) // 2}
    GEN["r%d" % _i] = (_direct, {1: _share}, _rng.sample(["U", "B"], _rng.randint(0, 2)))
    CASES.append(case(genesis="r%d" % _i, wallets="r%d" % _i, supplies="r%d" % _i, text=str(_total), chain=0))


def setup(patches=None):
    img, m, state = A.setup(patches)
    rel = img.relative()
    for start, end in FDES.items():
        assert img.exact_fde(start)[1] == end, hex(start)
    for slot, target in SLOTS.items():
        assert rel[slot] == target, hex(slot)

    def rayon(mm):
        mm.regs[X.RAX] = WORKER
    m.slots[RAYON_TLS] = m.calls[RAYON_TLS] = rayon

    def event(mm, state):
        mem, r = mm.memory, mm.regs
        users, ev = r[X.RSI], r[X.R8]
        name = mem.bytes_at(mem.read(ev + 16, 8), mem.read(ev + 24, 8)).decode()
        if mem.read(ev, 8) != I64_MIN + 0x10 or r[X.RDI] != EXCH + 0xB9B or mem.read(users + 16, 8) != 1:
            raise X.Halt("event shape")
        if mem.bytes_at(r[X.RDX], 12) != mem.bytes_at(EXCH + 0x60, 12) or mem.bytes_at(r[X.RCX], 0x20) != bytes(0x20):
            raise X.Halt("event time or context")
        state["events"].append("%s/%s/%016x" % (NAMES[mem.bytes_at(mem.read(users + 8, 8), 20)], name, mem.read(ev + 32, 8)))
    R.capture_event = event
    m.real = R.Text(img, frozenset(m.slots) | frozenset(m.calls))
    return img, m, state


def ring(mem, at, buf, rows):
    mem.put_bytes(buf, b"".join(rows)) if rows else None
    for i, v in enumerate((len(rows), buf if rows else 8, 0, len(rows))):
        mem.write(at + 8 * i, 8, v)


def words(*v):
    return struct.pack("<%dQ" % len(v), *v)


def put_state(m, state, c):
    mem = m.memory
    mem.reset(R.SCRATCH)
    state["bump"] = P.BUMP
    R.put_spot_state(mem, "three", "none")
    R.put_common(m, "open", "third", "nobody", "empty")
    A.put_gate(m, (0, 0, 0, c["sender"], "three", "0", "00", "-", "-", "open"))
    R.put_users(mem, HOLD[c["wallets"]])
    mem.put_bytes(P.ADDR, R.SENDERS[c["sender"]])
    mem.write(EXCH + 0xB9A, 1, c["chain"])
    # rayon
    mem.put_bytes(WORKER, bytes(0x600))
    mem.write(WORKER, 8, WORKER + 0x100)
    mem.write(WORKER + 0x100 + 0x110, 8, WORKER + 0x300)
    ring(mem, EXCH + OFF_SUPPLY, SUPPLY_BUF, [words(*kv) for kv in sorted(SUPPLIES[c["supplies"]].items())])
    # the staged genesis of the token, 0x58 bytes: users, existing tokens, blacklist
    rows = []
    if GEN[c["genesis"]] is not None:
        users, existing, blocked = GEN[c["genesis"]]
        entry, buf = GEN_BUF + 8, GEN_BUF + 0x100
        by_address = sorted((R.SENDERS[w], v) for w, v in users.items())
        value = bytearray(0x58)
        rows = [words(c["token"]) + bytes(value)]
        ring(mem, EXCH + OFF_GENESIS, GEN_BUF, rows)
        ring(mem, entry, buf, [a + bytes(4) + words(v) for a, v in by_address])
        ring(mem, entry + 0x20, buf + 0x200, [words(*kv) for kv in sorted(existing.items())])
        if blocked:
            leaf = bytearray(0xE8)
            for i, a in enumerate(sorted(R.SENDERS[w] for w in blocked)):
                leaf[8 + 20 * i:28 + 20 * i] = a
            struct.pack_into("<H", leaf, 0xE6, len(blocked))
            mem.put_bytes(buf + 0x300, bytes(leaf))
            mem.put_bytes(entry + 0x40, words(buf + 0x300, 0, len(blocked)))
    else:
        ring(mem, EXCH + OFF_GENESIS, GEN_BUF, [])
    if c["native"] != "-":
        mem.put_bytes(EXCH + 0x80, words(1, int(c["native"])))
    rows, inner = [], DEL_BUF + 0x400
    for w, amounts in sorted(DELEGATED[c["delegated"]].items(), key=lambda kv: R.SENDERS[kv[0]]):
        ring(mem, inner, inner + 0x20, [bytes([i + 1]) * 20 + bytes(4) + words(v) + bytes(0x10) for i, v in enumerate(amounts)])
        rows.append(R.SENDERS[w] + bytes(4) + mem.bytes_at(inner, 0x20))
        inner += 0x100
    ring(mem, EXCH + OFF_DELEGATIONS, DEL_BUF, rows)
    count = mem.read(EXCH + 0xB8, 8)
    if c["token"] < count:
        row = mem.read(EXCH + 0xB0, 8) + ROW * c["token"]
        if c["name"] != "-":
            mem.put_bytes(NAME_BUF, c["name"].encode())
            R.put_vec(mem, row + 0x30, NAME_BUF, len(c["name"]))
        if c["listed"] != "1":
            listed = [int(x) for x in c["listed"].split(",")] if c["listed"] != "-" else []
            mem.put_bytes(LIST_BUF, words(*listed) if listed else bytes(8))
            R.put_vec(mem, row + 0x50, LIST_BUF, len(listed))
    mem.put_bytes(A.ACTION, b"\x5a" * 0x200)
    mem.write(A.ACTION, 8, I64_MIN + 3)
    mem.write(A.ACTION + 0x20, 8, c["token"])
    mem.write(A.ACTION + 0x28, 1, c["no_hl"])
    text = c["text"].encode()
    mem.put_bytes(TEXT, text or b"\0")
    R.put_vec(mem, A.ACTION + 8, TEXT if text else 1, len(text))


def credited(mem):
    """The map of 0x3c003c0, user -> tokens, from its ring of 0x30-byte rows (it starts empty)."""
    cap, ptr, head, n = (mem.read(EXCH + OFF_CREDITED + 8 * j, 8) for j in range(4))
    out = []
    for j in range(n):
        row = ptr + 0x30 * ((head + j) % cap)
        leaf, height, count = (mem.read(row + 0x18 + 8 * i, 8) for i in range(3))
        if height:
            raise X.Halt("credited set has levels")
        out.append(NAMES[mem.bytes_at(row, 20)] + ":" + "+".join(str(mem.read(leaf + 8 + 8 * i, 8)) for i in range(count)))
    return ",".join(out) or "-"


# users, the supplies, the credited map, the users' records
MUTABLE = [(OFF_CREDITED, OFF_CREDITED + 0x20), (R.OFF_USERS, R.OFF_USERS + 0x48), (OFF_SUPPLY, OFF_SUPPLY + 0x20), (0x968, 0x9B0)]


def rest_of(mem):
    data = bytearray(mem.bytes_at(EXCH, P.EXCH_SIZE))
    for lo, hi in MUTABLE:
        data[lo:hi] = bytes(hi - lo)
    rows, n = mem.read(EXCH + 0xB0, 8), mem.read(EXCH + 0xB8, 8)
    return bytes(data), mem.bytes_at(rows, ROW * n), mem.bytes_at(GEN_BUF, 0x600)


def prices(mem):
    ptr, n = mem.read(EXCH + R.OFF_BOOKS + 8, 8), mem.read(EXCH + R.OFF_BOOKS + 16, 8)
    return [mem.read(ptr + R.BOOK * i + 0x108, 8) for i in range(n)], \
        [mem.bytes_at(ptr + R.BOOK * i, 0x108) + mem.bytes_at(ptr + R.BOOK * i + 0x110, R.BOOK - 0x110) for i in range(n)]


def run_case(m, state, c):
    mem = m.memory
    state.update(alerts=[], event="-", register="-", mode="real", stake="-", stake_tag=0x1A2, price_pairs=[],
                 enable=False, enabled=False, asked_before=0, price=None, stop=False, events=[])
    put_state(m, state, c)
    before, given = rest_of(mem), mem.bytes_at(A.ACTION, 0x200)
    price0, books0 = prices(mem)
    try:
        m.run(A.HANDLER, {X.RDI: P.OUT, X.RSI: A.ACTION, X.RDX: P.ADDR, X.RCX: EXCH})
    except X.Panicked as exc:
        return ["panic:" + str(exc)] + ["-"] * 6
    kind, tag = mem.read(P.OUT, 1), mem.read(P.OUT + 0x10, 2)
    if kind == 0xE:
        outcome = "done"
    elif kind != 0xF:
        raise X.Halt("result kind %#x" % kind)
    elif tag == 0xBC:
        outcome = "0xbc:%d" % mem.read(P.OUT + 0x12, 1)
    elif tag in (0xEE, 0xF9):
        outcome = "%#x:%s" % (tag, mem.bytes_at(mem.read(P.OUT + 0x18, 8), mem.read(P.OUT + 0x20, 8)).decode())
    else:
        outcome = "%#x" % tag
    price1, books1 = prices(mem)
    now = rest_of(mem)
    if now != before or mem.bytes_at(A.ACTION, 0x200) != given or books0 != books1:
        raise X.Halt("the exchange, the action or a book changed")
    supplies = [struct.unpack("<QQ", mem.bytes_at(mem.read(EXCH + OFF_SUPPLY + 8, 8) + 16 * (
        (mem.read(EXCH + OFF_SUPPLY + 16, 8) + j) % max(mem.read(EXCH + OFF_SUPPLY, 8), 1)), 16))
        for j in range(mem.read(EXCH + OFF_SUPPLY + 24, 8))]
    changed = ["%d=%d" % (i, b) for i, (a, b) in enumerate(zip(price0, price1)) if a != b]
    return [outcome, R.show_wallets(R.read_users(mem)), ",".join("%d=%d" % kv for kv in supplies) or "-",
            ",".join(changed) or "-", credited(mem), ";".join(state["events"]) or "-", ",".join(state["alerts"]) or "-"]


KEYS = ["token", "sender", "text", "no_hl", "genesis", "wallets", "supplies", "native", "delegated", "chain", "name", "listed"]
HEADER = ["case", *KEYS, "outcome", "wallets_after", "supplies_after", "prices_after", "credited", "events", "alerts"]


def pairs(d):
    return ",".join("%s=%s" % kv for kv in d.items()) or "-"


def inputs(c):
    """The inputs of a row, spelled out."""
    out = []
    for k in KEYS:
        v = c[k]
        if k == "text":
            v = "=" + v.encode().hex()
        elif k == "genesis":
            g = GEN[v]
            v = "-" if g is None else "|".join((pairs(g[0]), pairs(g[1]), ",".join(g[2]) or "-"))
        elif k == "wallets":
            v = R.show_wallets(HOLD[v])
        elif k == "supplies":
            v = pairs(SUPPLIES[v])
        elif k == "delegated":
            v = ";".join("%s:%s" % (w, "+".join(map(str, a)) or "0") for w, a in DELEGATED[v].items()) or "-"
        out.append(str(v))
    return out


def table(patches=None):
    _img, m, state = setup(patches)
    return [[str(i), *inputs(c), *run_case(m, state, c)] for i, c in enumerate(CASES)]


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def summary(rows):
    out = {}
    for r in rows:
        out[r[13]] = out.get(r[13], 0) + 1
    shares = sum(r[13] == "done" and "|-|" not in r[5] for r in rows)
    return {"cases": len(rows), "outcomes": dict(sorted(out.items())), "with_existing_token_shares": shares}


MUTATIONS = [
    ("100M lots minimum -> 100M + 1 (0x3bf5188)", {0x3BF5189: 0x01}),
    ("supply equality inverted (setne -> sete at 0x3bf549b)", {0x3BF549C: 0x94}),
    ("Hyperliquidity share compared the other way (jae -> jb at 0x3bf56d4)", {0x3BF56D4: 0x72}),
    ("the name HYPE -> HYPF (0x3bf56da)", {0x3BF56DF: 0x46}),
    ("blacklisted user paid (je -> nop at 0x3bf5901)", {0x3BF5901 + i: 0x90 for i in range(6)}),
    ("price numerator 10^12 -> 10^12 + 1 (0x3bf5c33)", {0x3BF5C35: 0x01}),
    ("credits at price 0 (mov r9,r14 -> xor r9d,r9d at 0x3bf5ea0)", {0x3BF5EA0: 0x45, 0x3BF5EA1: 0x31, 0x3BF5EA2: 0xC9}),
    ("native token test inverted (jne -> je at 0x38db074)", {0x38DB074: 0x74}),
    ("dust not taken off the weight (sub -> cmp at 0x38db1a0)", {0x38DB1A1: 0x3B}),
    ("smallest share 1 lot -> 2 lots (0x3bfbc5b)", {0x3BFBC5C: 0x02}),
    ("price only for pairs not quoted in USDC (jne -> je at 0x2c52bc2)", {0x2C52BC2: 0x74}),
    ("chain not passed on (0x2c525ab: movzx edx,cl -> xor edx,edx)", {0x2C525AB: 0x31, 0x2C525AC: 0xD2, 0x2C525AD: 0x90}),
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
