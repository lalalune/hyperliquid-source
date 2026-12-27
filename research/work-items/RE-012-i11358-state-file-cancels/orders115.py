"""What #115 does with the open orders of a state file: `orders.rmp` and `steps.tsv`.

`orders.rmp` is a synthetic state. #115 places its orders through its own admission
(`PLACED`), and `partly` then makes the changes of trades and prices. For each row of
`steps.tsv` one action, or the scheduled cancel of an account (0x2bf9910), runs on
the live state, and #115 writes its state file. The row has the result and the SHA-256
of that file.

The target is interpreted by `tools/x86_115.py`. It never runs as a process.
"""
import hashlib
import json
import struct
from pathlib import Path

import base
import live
import mp

HERE = Path(__file__).resolve().parent
A, B, C, D, E, F, G, P, Q, R = (bytes([v]) * 20 for v in (0x91, 0x23, 0x12, 0x71, 0x9D, 0x0F, 0x44, 0x31, 0x32, 0x33))
NAMES = dict(zip("ABCDEFGPQR", (A, B, C, D, E, F, G, P, Q, R)))
# Older than any nonce that is let in.
OLD = 5 * 86_400_000
NOBODY = b"\x55" * 20
M = base.M
T0 = base.MS0
hexed = lambda v: "0x" + v.hex()
cloid = lambda n: "0x%032x" % n


def order(a, b, p, s, r=False, t=None, c=None):
    row = dict(a=a, b=b, p=p, s=s, r=r, t=t or {"limit": {"tif": "Gtc"}})
    return row | ({"c": c} if c else {})


def trigger(price, kind, market=True):
    return {"trigger": {"isMarket": market, "triggerPx": price, "tpsl": kind}}


def orders(*rows, grouping="na"):
    return {"type": "order", "orders": list(rows), "grouping": grouping}


def first(raw):
    """`base.state` with four more accounts, a third market and a position of A: long 1000 lots."""
    t = base.state(raw)
    l = t["exchange"]["locus"]
    us = l["cls"][0]["user_states"]
    us.put("user_to_state", [[hexed(v), M(u=10**12)] for v in (F, A, B, C, E)])
    us["user_to_state"][1][1].put("p", M(p=[[0, M(s=1000, l=M(C=10), M=50, e=50_000_000)]], n=1))
    us.put("users_with_positions", [hexed(A)])
    us.put("asset_to_oi_szi", [[0, 1000]])
    cls = l["cls"][0]
    cls["meta"]["universe"].append(M(szDecimals=2, name="QRS", marginTableId=50, marginMode="normal"))
    cls["oracle"]["pxs2"].append([M(u=base.T0, p=30000, d=30000)] * 3)
    t["exchange"]["perp_dexs"][0]["books"].append(base.book(2))
    scl = l["scl"]
    scl.put("user_states", [[hexed(v), M(b=[[0, M(t=10**12)], [1, M(t=10**12)]])] for v in (C, D, G)] + scl["user_states"])
    l["ust"].extend([[hexed(C), M()]])
    # D to G have no row in `ust`. D is an allowed validator, E a broadcaster and F the signer
    # of a validator. P and Q are keys of D; P is a broadcaster and Q a signer. R is a key of F.
    staking = t["exchange"]["c_staking"]
    staking["allowed_validators"].append(hexed(D))
    staking["broadcasters"].extend([hexed(P), hexed(E)])
    for validator, signer in ((b"\x0e" * 20, F), (b"\x10" * 20, Q)):
        profile = mp.Map(staking["validator_to_profile"][0][1])
        profile.put("signer", hexed(signer))
        staking["validator_to_profile"].append([hexed(validator), profile])
    t["exchange"]["agent_tracker"]["agent_to_user"].extend([[hexed(k), hexed(v)] for k, v in ((P, D), (Q, D), (R, F))])
    t["exchange"].put("evm_enabled", True)
    # One long period, so that no step begins another.
    t["exchange"]["begin_block_logic_guard"].put("bucket_millis", 10**13)
    return t


K = cloid
PLACED = [
    (C, orders(order(0, True, "4.8", "4"))),
    (B, orders(order(0, False, "5.1", "30", c=K(1)), order(0, False, "5.2", "30", c=K(2)), order(0, False, "5.2", "20", c=K(3)), order(0, False, "5.2", "10", c=K(4)))),
    (B, orders(order(0, True, "4.9", "7"), order(1, False, "7.5", "5"), order(2, True, "2.9", "9"))),
    (A, orders(order(0, False, "6", "5", r=True), order(0, False, "6.1", "2", r=True), order(0, False, "5.2", "12", c=K(5)))),
    (A, orders(order(0, False, "6", "10", r=True, t=trigger("6", "tp"), c=K(8)), order(0, False, "4", "10", r=True, t=trigger("4", "sl")), grouping="positionTpsl")),
    (A, orders(order(1, True, "6.9", "10"), order(1, False, "8", "10", r=True, t=trigger("8", "tp", False)), order(1, False, "6", "10", r=True, t=trigger("6", "sl")), grouping="normalTpsl")),
    (B, orders(order(1, True, "6.9", "3"), order(1, False, "8", "3", r=True, t=trigger("8", "tp")), grouping="normalTpsl")),
    (A, orders(order(10000, False, "0.06", "2000", c=K(7)), order(10000, True, "0.049", "1000"))),
    (B, orders(order(10000, False, "0.06", "500", c=K(1)), order(10000, True, "0.049", "300"), order(10000, True, "0.048", "300"))),
    (C, orders(order(10000, True, "0.048", "400"))),
    # The last order takes the slot of the first, so for B the order of the slots is not that of the IDs.
    (B, orders(order(0, False, "5.4", "3"), order(0, False, "5.5", "4"))),
    (B, {"type": "cancel", "cancels": [{"a": 0, "o": 124}]}),
    (B, orders(order(0, False, "5.6", "5"))),
]


def partly(raw):
    """Two orders partly filled, other prices, another position and leverage of A, another margin
    table of XYZ, and C frozen for the token SPT."""
    t = mp.load(raw)
    e = t["exchange"]
    fills = [(e["perp_dexs"][0]["books"][0], 102, 1, 1800), (e["spot_books"][0], 120, 1, 30000)]
    for book, oid, half, lots in fills:
        slot = dict(map(tuple, book["oid_to_key"]))[oid]
        row = book["bod"]["e"][slot][0][1]
        row.put("r", row["r"] - lots)
        for price, level in book["halfs"][half]["levels"]:
            if abs(price) == row["c"]["l"]:
                level["s"].put("s", level["s"]["s"] - lots)
        book.put("total_sz", book["total_sz"] - lots)
    cls = e["locus"]["cls"][0]
    for asset, row in enumerate(cls["oracle"]["pxs2"]):
        row[:] = [M(u=base.T0, p=px["p"] + 100 * i + 10 * asset + 1, d=px["d"] + 100 * i + 10 * asset + 2) for i, px in enumerate(row)]
    position = cls["user_states"]["user_to_state"][1][1]["p"]["p"][0][1]
    position.put("s", 1200)
    position.put("l", M(C=8))
    cls["user_states"].put("asset_to_oi_szi", [[0, 1200]])
    cls["meta"]["universe"][1].put("marginTableId", 3)
    e["locus"]["scl"]["meta"]["token_infos"][1].put("frozen_users", [hexed(C)])
    return mp.dump(t)


# Account, kind and arguments: `asset:oid`, or `asset:cloid` for `cloid`. `D+P` is an action
# that the key P signed for D, and `D@E` one in a bundle of the broadcaster E. `old` is a
# `noop` with a nonce that is too old.
STEPS = """
B cancel 0:101
C cancel 0:100
B cancel 0:105 0:102 0:101 0:999 0:109
B cloid 0:4 0:1 0:3
A cancel 0:108
A cancel 0:112
A cloid 0:5 0:8
A cancel 0:109 0:111
A cancel 1:115
A cancel 1:113
B cancel 1:117 1:106
B cancel 1:116
B cloid 10000:1
C cancel 10000:123
C cancel 10000:999 99:5
B cancel 10000:121 10000:122 10000:119
A cancel 10000:118 99:5
A cancel 99:5 10007:5
A cancel 10000:118 10007:5
A cancel 10000:118
A cloid 99:5
A cancel
A cancel 10000:119
B cancel 2:107
B cancel 3:107
D noop
E noop
D+P noop
D+Q noop
G@E old
E@E noop
E name somebody
E big true
E big false
F+R noop
F noop
D+P@E noop
G@E noop
A noop
""".strip().splitlines()


def action(kind, args):
    pairs = [tuple(map(int, arg.split(":"))) for arg in args] if kind in ("cancel", "cloid") else []
    return json.dumps({
        "cancel": lambda: {"type": "cancel", "cancels": [{"a": a, "o": o} for a, o in pairs]},
        "cloid": lambda: {"type": "cancelByCloid", "cancels": [{"asset": a, "cloid": cloid(c)} for a, c in pairs]},
        "noop": lambda: {"type": "noop"},
        "old": lambda: {"type": "noop"},
        "name": lambda: {"type": "setDisplayName", "displayName": args[0]},
        "big": lambda: {"type": "evmUserModify", "usingBigBlocks": args[0] == "true"},
    }[kind]())


def run(w, name, ms, kind, args):
    """One action through the admission."""
    who, _, sender = name.partition("@")
    who, _, key = who.partition("+")
    nonce = ms - OLD if kind == "old" else ms
    key, sender = NAMES[key or who], NAMES[sender] if sender else NOBODY
    return result(w, w.admit(NAMES[who], nonce, action(kind, args), key=key, sender=sender), kind)


def result(w, reply, kind):
    """The tag of a refused action, or the status of each row of a cancel."""
    if reply[0] == 0x0F:
        return "refused %#x" % int.from_bytes(reply[0x10:0x12], "little")
    if kind not in ("cancel", "cloid"):
        return "done"
    assert reply[0] == 1, reply.hex()
    at, count = int.from_bytes(reply[0x10:0x18], "little"), int.from_bytes(reply[0x18:0x20], "little")
    return " ".join(["rows"] + ["%#x" % w.u(at + 0x70 * i, 2) for i in range(count)])


def clock(w, ms):
    """What the begin step 0x5483850 stores before its first call: time, height and round."""
    days, rest = divmod(ms, 86_400_000)
    w.memory.copy(w.S + 0x6C, w.S + 0x60, 12)
    w.memory.put_bytes(w.S + 0x60, struct.pack("<iII", live.packed_day(days), rest // 1000, rest % 1000 * 1_000_000))
    w.memory.write(w.S + 0x28, 8, w.q(w.S + 0x28) + 1)
    for at in (0x30, 0xE08, 0xF28):
        w.memory.write(w.S + at, 8, w.q(w.S + 0x30) + (at == 0x30))


def start(image):
    raw = first((live.PACKETS / "RE-009-node115-abci-named-checkpoint/populated.rmp").read_bytes())
    raw = mp.dump(raw)
    w = live.Live(image, live.Loaded(image, raw))
    assert w.file() == raw
    for n, (who, what) in enumerate(PLACED):
        reply = w.admit(who, T0 + 1 + n, json.dumps(what))
        assert reply[0] != 0x0F, reply.hex()
    return partly(w.file())


def steps(image, raw, keep=None):
    """Every row of `steps.tsv`. The scheduled cancels start from the first state again."""
    loaded = live.Loaded(image, raw)
    w = live.Live(image, loaded)
    assert w.file() == raw, "#115 writes the state as it read it"
    out = []

    def row(ms, name, kind, args, got):
        file = w.file()
        if keep:
            (keep / ("%d.rmp" % len(out))).write_bytes(file)
        out.append("\t".join([str(ms), name, kind, " ".join(args) or "-", got, hashlib.sha256(file).hexdigest()]))

    for n, line in enumerate(STEPS):
        name, kind, *args = line.split()
        ms = T0 + 1000 + 200 * n
        clock(w, ms)
        row(ms, name, kind, args, run(w, name, ms, kind, args))
    w = live.Live(image, loaded)
    for n, name in enumerate("AB"):
        ms = T0 + 1000 + 200 * n
        clock(w, ms)
        w.call(0x2BF9910, (w.S, w.new(20, NAMES[name]), 2, 0, 15, 0))
        row(ms, name, "scheduled", [], "done")
    return "".join(line + "\n" for line in out)


if __name__ == "__main__":
    import sys

    image = live.x.load_image()
    raw = start(image)
    (HERE / "orders.rmp").write_bytes(raw)
    keep = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    (HERE / "steps.tsv").write_text(steps(image, raw, keep))
