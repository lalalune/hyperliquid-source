#!/usr/bin/env python3
"""RE-004 #3908: the spotDeploy arms that change one token's row or status, run from node #115
bytes through the handler 0x2948700 to its return.

  setFullName                 0x2948c1a -> 0x2c54190   row +0x68
  setDeployerTradingFeeShare  0x2948a4f -> 0x421e240 (percent text), 0x2c58880   row +0x118
  enableFreezePrivilege       0x29489b9 -> 0x2c56a80   row +0x10 (a set of addresses)
  freezeUser                  0x2948a11 -> 0x2c55040, 0x3c4a580
  revokeFreezePrivilege       0x2948d9d -> 0x2c579f0
  disableQuoteToken           0x2948b9a -> 0x2c53550   status map, reserve accumulators

The machine and exchange are those of RE-004-i3908-spot-deploy-admission. The order cancellation
the last two groups start is recorded, not run: 0x23e3680 and 0x2d34a60 (one user's orders in one
pair), 0x23e8450 and 0x2d324a0 (all orders of one pair), 0x241a3c0 (what is done with the
cancelled orders, here an empty list).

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
    "spot_deploy_admission", ROOT / "research/work-items/RE-004-i3908-spot-deploy-admission/emulate.py")
A = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(A)
R, X, P, Q = A.R, A.X, A.P, A.R.Q
EXCH, H, I64_MIN, ROW = A.EXCH, A.H, A.I64_MIN, R.ROW

FDES = {0x2C54190: 0x2C5425E, 0x2C58880: 0x2C58947, 0x421E240: 0x421E4DD, 0x2C56A80: 0x2C56DB0,
        0x2C55040: 0x2C552E8, 0x3C4A580: 0x3C4A730, 0x2C579F0: 0x2C57AFE, 0x2C53550: 0x2C5384A,
        0x3CE6D20: None}
SLOTS = {0x64E7D10: 0x3C4A580, 0x64E50C8: 0x421E240}
CANCEL_USER, CANCEL_USER_TRIGGERS = 0x23E3680, 0x2D34A60
CANCEL_ALL, CANCEL_ALL_TRIGGERS, CANCELLED = 0x23E8450, 0x2D324A0, 0x241A3C0

TEXT = A.ACTION + 0x100                 # the action's string, inside the action snapshot
GENESIS_BUF = H + 0x4C000
NAME_BUF, LIST_BUF = H + 0x4C400, H + 0x4C500
TREE = H + 0x50000                      # freeze sets, 0x200 a node
BIG_ROWS = H + 0x80000                  # 200 token rows
OFF_GENESIS = 0x590
SETS = {"-": None, "0": 0, "1": 1, "3": 3, "11": 11, "998": 998, "999": 999, "1000": 1000}


def user(i):
    """The i-th frozen address; they are in order. Freezing 0..n leaves room for a new one."""
    return bytes([0x40 + (i >> 8)]) * 2 + bytes([i & 0xFF]) * 18


NEW = {"new": bytes([0x40]) * 2 + b"\x00" * 17 + b"\x01", "low": bytes([1]) * 20, "high": b"\xff" * 20}

SHARES = ["0%", "0.001%", "0.0005%", "0.499%", "0.5%", "0.501%", "1%", "99.999%", "100%", "100.001%", "1e1%", "+1%",
          "-1%", "-0%", " 1%", "1 %", "1.%", ".5%", "%", "", "1", "1%%", "abc%", "nan%", "inf%", "9223372036854775%",
          "9223372036854775.806%", "9223372036854775.807%", "79228162514264337593543950335%", "1e30%", "1_0%",
          "0" * 98 + "1%", "0" * 99 + "1%", "0.4990000000000000000000000000000001%"]
NAMES = {"empty": "", "a": "a", "50": "x" * 50, "51": "x" * 51, "100": "x" * 100, "101": "x" * 101,
         "utf50": "\u00e9" * 25, "utf51": "\u20ac" * 17, "spaces": "  Two  Words ", "quote": "\"\\\n"}
GENESIS = {"-": ([], "ring"), "2": ([2], "ring"), "other": ([1, 3, 9], "ring"), "tree2": ([1, 2], "tree"),
           "tree": ([1, 3], "tree"), "0,2,4,9": ([0, 2, 4, 9], "ring")}
STATUSES = {"-": [], "on": [(0, 0), (2, 0), (6, 0)], "off": [(0, 1), (2, 1), (6, 1)], "two": [(2, 2), (6, 3)],
            "others": [(1, 0), (3, 1), (8, 0)]}
RESERVES = ("empty", "q", "tree", "tree32")

# (action, token, sender, argument, freeze set, name set, share, genesis, status, chain, rows, reserves)
BASE = ("-", "-", 0, "-", "-", 0, "ten", "empty")
OPS = [(7, t, s, n, "-", name, 0, "-", "-", 0, "ten", "empty")
       for t, s in ((2, "U"), (4, "V"), (0, "W"), (2, "V")) for n in NAMES for name in ("-", "set", "blank")]
OPS += [(9, t, "U", x, "-", "-", share, "-", "-", chain, rows, "empty")
        for t, rows in ((2, "ten"), (195, "many"), (196, "many")) for x in (SHARES if t == 2 else SHARES[:10])
        for share in (0, 1, 499, 500, 100_000) for chain in ((0, 3) if x in SHARES[:10] else (0,))]
OPS += [(9, 2, "U", x, "-", "-", 500, "-", "-", c, "ten", "empty") for c in (1, 2, 4) for x in ("0%", "0.499%", "0.5%")]
OPS += [(11, t, s, "-", f, "-", 0, g, st, 0, "ten", "empty")
        for t, s in ((0, "W"), (2, "U"), (6, "U"), (4, "V")) for f in ("-", "0", "3", "999") for g in GENESIS for st in STATUSES]
OPS += [(11, t, "V", "-", "-", "-", 0, "-", "on", 0, "ten", "empty") for t in (2, 999)]
OPS += [(12, 2, "U", "%s/%d" % (who, flag), f, "-", 0, "-", "-", 0, rows, "empty")
        for who in ("0", "5", "last", "new", "low", "high") for flag in (0, 1, 2) for f in SETS for rows in ("ten", "none", "wide")]
OPS += [(12, 2, "U", "%s/1" % who, f, "-", 0, "-", "-", 0, "past", "empty") for who in ("0", "new") for f in ("-", "3")]
OPS += [(12, t, s, "new/1", "3", "-", 0, "-", "-", 0, "ten", "empty") for t, s in ((0, "W"), (4, "V"), (4, "U"), (999, "U"))]
OPS += [(13, t, s, "-", f, "-", 0, g, "-", 0, "ten", "empty")
        for t, s in ((0, "W"), (2, "U"), (2, "V"), (4, "V")) for f in SETS for g in ("-", "2")]
OPS += [(15, t, s, "-", "-", "-", 0, "-", st, 0, "ten", r)
        for t, s in ((0, "W"), (2, "U"), (6, "U"), (3, "U"), (4, "V"), (2, "V")) for st in STATUSES for r in RESERVES]


def argument(op):
    if op[0] == 7:
        return NAMES[op[3]].encode()
    return op[3].encode() if op[0] == 9 else None


def frozen_user(who, count):
    return NEW[who] if who in NEW else user(max(count - 1, 0) if who == "last" else int(who))


def setup(patches=None):
    img, m, state = A.setup(patches)
    rel = img.relative()
    for start, end in FDES.items():
        assert end is None or img.exact_fde(start)[1] == end, hex(start)
    for slot, target in SLOTS.items():
        assert rel[slot] == target, hex(slot)
    mem = m.memory

    def record(name, book, who):
        def hook(mm):
            r = mm.regs
            spot = (r[book[0]] - mem.read(EXCH + R.OFF_BOOKS + 8, 8)) // R.BOOK if book[1] == "book" else r[book[0]]
            if book[1] == "triggers" and r[X.RDI] != EXCH + 0x3CE8:
                raise X.Halt("trigger map address")
            if who and mm.regs[X.RDX] != 1:
                raise X.Halt("cancel flag")
            state["cancel"].append("%s:%d%s" % (name, spot, "/" + mem.bytes_at(r[X.RSI], 20).hex() if who else ""))
        return hook

    def cancelled(mm):
        if mem.read(mm.regs[X.RDI] + 0x10, 8) or mm.regs[X.RSI] != EXCH:
            raise X.Halt("cancelled orders")
        state["cancel"].append("done")
    hooks = {CANCEL_USER: record("user", (X.RDI, "book"), True),
             CANCEL_USER_TRIGGERS: record("user_triggers", (X.RCX, "triggers"), True),
             CANCEL_ALL: record("all", (X.RDI, "book"), False),
             CANCEL_ALL_TRIGGERS: record("all_triggers", (X.RSI, "triggers"), False), CANCELLED: cancelled}
    for at, hook in hooks.items():
        m.slots[at] = m.calls[at] = hook
    m.real = R.Text(img, frozenset(m.slots) | frozenset(m.calls))
    return img, m, state


def put_set(mem, at, count):
    """BTreeSet<[u8; 20]>: parent +0, keys +8, parent index +0xe4, length +0xe6, edges +0xe8."""
    keys, nodes = [user(i) for i in range(count)], [0]

    def build(keys, height):
        node = TREE + 0x200 * nodes[0]
        nodes[0] += 1
        mem.put_bytes(node, bytes(0x148))
        own, children = keys, []
        if height:
            fan = min(12, max(2, -(-(len(keys) + 1) // (12 ** height))))
            size, extra = divmod(len(keys) - (fan - 1), fan)
            own, pos = [], 0
            for i in range(fan):
                n = size + (i < extra)
                children.append(build(keys[pos:pos + n], height - 1))
                pos += n
                if i < fan - 1:
                    own.append(keys[pos])
                    pos += 1
        mem.put_bytes(node + 8, b"".join(own))
        mem.write(node + 0xE6, 2, len(own))
        for i, child in enumerate(children):
            mem.write(node + 0xE8 + 8 * i, 8, child)
            mem.write(child, 8, node)
            mem.write(child + 0xE4, 2, i)
        return node
    height = 0 if count <= 11 else 1 if count < 144 else 2
    root = build(keys, height) if count else 0
    for i, v in enumerate((1, root, height if count else 0, count)):
        mem.write(at + 8 * i, 8, v)


def read_set(mem, at):
    present, root, height, count = (mem.read(at + 8 * i, 8) for i in range(4))
    if present & 0xFFFFFFFF == 0:
        return None
    out = []

    def walk(node, height, top):
        n = mem.read(node + 0xE6, 2)
        if n > 11 or (not top and n < 5):
            raise X.Halt("node of %d keys" % n)
        for i in range(n + 1):
            if height:
                child = mem.read(node + 0xE8 + 8 * i, 8)
                if mem.read(child, 8) != node or mem.read(child + 0xE4, 2) != i:
                    raise X.Halt("parent link")
                walk(child, height - 1, False)
            if i < n:
                out.append(mem.bytes_at(node + 8 + 20 * i, 20))
    if root:
        walk(root, height, True)
    if len(out) != count or out != sorted(set(out)):
        raise X.Halt("set of %d, read %d" % (count, len(out)))
    return out


def put_genesis(mem, tokens, form):
    if form == "ring":
        for i, t in enumerate(tokens):
            mem.put_bytes(GENESIS_BUF + 16 * i, struct.pack("<QQ", t, 1000 + t))
        words = (len(tokens), GENESIS_BUF if tokens else 8, 0, len(tokens))
    else:
        leaf = bytearray(0xC0)
        for i, t in enumerate(tokens):
            struct.pack_into("<Q", leaf, 8 + 8 * i, t)
            struct.pack_into("<Q", leaf, 0x60 + 8 * i, 1000 + t)
        struct.pack_into("<H", leaf, 0xBA, len(tokens))
        mem.put_bytes(GENESIS_BUF, bytes(leaf))
        words = (I64_MIN, GENESIS_BUF, 0, len(tokens))
    for i, v in enumerate(words):
        mem.write(EXCH + OFF_GENESIS + 8 * i, 8, v)


def rows_at(mem):
    return mem.read(EXCH + 0xB0, 8)


def put_state(m, state, op):
    k, token, sender, arg, freeze, name, share, genesis, status, chain, rows, reserves = op
    mem = m.memory
    mem.reset(R.SCRATCH)
    state["bump"] = P.BUMP
    R.put_spot_state(mem, "three", "none")
    R.put_common(m, "open", "third", "rich", "empty")
    A.put_gate(m, (0, 0, 0, sender, "three", "0", "00", "-", "-", "open"))
    mem.put_bytes(P.ADDR, R.SENDERS[sender])
    P.put_quote(mem, EXCH + 0x378, STATUSES[status])
    put_genesis(mem, *GENESIS[genesis])
    Q.put_reserves(mem, *Q.reserve_kind(reserves))
    mem.write(EXCH + 0xB9A, 1, chain)
    if rows == "many":
        filler = mem.bytes_at(R.ROWS + ROW * 2, ROW)
        mem.put_bytes(BIG_ROWS, mem.bytes_at(R.ROWS, ROW * len(R.TOKENS)))
        for i in range(len(R.TOKENS), 200):
            mem.put_bytes(BIG_ROWS + ROW * i, filler)
        R.put_vec(mem, EXCH + 0xB0 - 8, BIG_ROWS, 200)
    count = mem.read(EXCH + 0xB8, 8)
    for i in range(count):
        mem.write(rows_at(mem) + ROW * i + 0x68, 8, I64_MIN)            # no full name
    if token < count:
        row = rows_at(mem) + ROW * token
        if freeze != "-":
            put_set(mem, row + 0x10, SETS[freeze])
        if name != "-":
            text = b"Old name" if name == "set" else b""
            mem.put_bytes(NAME_BUF, text)
            R.put_vec(mem, row + 0x68, NAME_BUF, len(text))
        mem.write(row + 0x118, 8, share)
        listed = {"none": [], "wide": [1, 0, 2], "past": [1, 3]}.get(rows)
        if listed is not None:
            mem.put_bytes(LIST_BUF, struct.pack("<%dQ" % len(listed), *listed))
            R.put_vec(mem, row + 0x50, LIST_BUF, len(listed))
    # the action
    mem.put_bytes(A.ACTION, b"\x5a" * 0x200)
    mem.write(A.ACTION, 8, I64_MIN + k)
    mem.write(A.ACTION + A.TOKEN_AT[k], 8, token)
    text = argument(op)
    if text is not None:
        mem.put_bytes(TEXT, text)
        R.put_vec(mem, A.ACTION + 8, TEXT if text else 1, len(text))
    if k == 12:
        who, flag = arg.split("/")
        mem.put_bytes(A.ACTION + 0x10, frozen_user(who, SETS[freeze] or 0))
        mem.write(A.ACTION + 0x24, 1, int(flag))


# row bytes a run may change: the freeze set, the full name, the fee share
ROW_MUTABLE = [(0x10, 0x30), (0x68, 0x80), (0x118, 0x120)]
EXCH_MUTABLE = [(0x378, 0x398), (0x4038, 0x4058)]


def outside(data, ranges):
    data = bytearray(data)
    for lo, hi in ranges:
        data[lo:hi] = bytes(hi - lo)
    return bytes(data)


def show_set(before, after):
    if after is None:
        return "-"
    old = set(before or [])
    gone, new = sorted(old - set(after)), sorted(set(after) - old)
    return "%d%s%s" % (len(after), "".join("+" + a.hex() for a in new), "".join("-" + a.hex() for a in gone)) \
        if len(new) + len(gone) <= 1 else "%d-all" % len(after)


def row_view(mem, i):
    row = rows_at(mem) + ROW * i
    if mem.read(row + 0x68, 8) == I64_MIN:
        name = None
    else:
        size = mem.read(row + 0x78, 8)
        name = mem.bytes_at(mem.read(row + 0x70, 8), size) if size else b""
    return read_set(mem, row + 0x10), name, mem.read(row + 0x118, 8)


def rest_of(mem):
    count = mem.read(EXCH + 0xB8, 8)
    fixed = [mem.bytes_at(rows_at(mem) + ROW * i, ROW) for i in range(count)]
    return outside(mem.bytes_at(EXCH, P.EXCH_SIZE), EXCH_MUTABLE), fixed


def run_case(m, state, op):
    k, token = op[0], op[1]
    mem = m.memory
    state.update(alerts=[], event="-", register="-", mode="real", stake="-", stake_tag=0x1A2, price_pairs=[],
                 enable=False, enabled=False, asked_before=0, price=None, stop=False, cancel=[])
    put_state(m, state, op)
    given = mem.bytes_at(A.ACTION, 0x200)
    exch0, rows0 = rest_of(mem)
    row0 = row_view(mem, token) if token < len(rows0) else None
    reserves0 = dict(Q.read_reserves(mem)[1])
    try:
        m.run(A.HANDLER, {X.RDI: P.OUT, X.RSI: A.ACTION, X.RDX: P.ADDR, X.RCX: EXCH})
    except X.Panicked as exc:
        return ["panic:" + str(exc)] + ["-"] * 6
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
    exch1, rows1 = rest_of(mem)
    if exch1 != exch0 or len(rows1) != len(rows0):
        raise X.Halt("exchange changed")
    for i, (a, b) in enumerate(zip(rows0, rows1)):
        if (a != b) if i != token else outside(a, ROW_MUTABLE) != outside(b, ROW_MUTABLE):
            raise X.Halt("token row %d changed" % i)
    if row0 is None:
        shown = ["-", "-", "-"]
    else:
        after = row_view(mem, token)
        shown = [show_set(row0[0], after[0]), "-" if after[1] is None else "=" + after[1].hex(), str(after[2])]
    left = dict(Q.read_reserves(mem)[1])
    if any(reserves0.get(key) != v for key, v in left.items()):
        raise X.Halt("a reserve accumulator changed")
    return [outcome, *shown, P.read_quote(mem),
            ",".join(map(str, sorted(set(reserves0) - set(left)))) or "-", ";".join(state["cancel"]) or "-"]


HEADER = ["case", "action", "token", "sender", "argument", "freeze", "name", "share", "genesis", "status", "chain", "rows",
          "reserves", "outcome", "freeze_after", "name_after", "share_after", "status_after", "reserves_dropped", "cancelled"]


def table(patches=None):
    _img, m, state = setup(patches)
    rows = []
    for i, op in enumerate(OPS):
        text = argument(op)
        shown = "=" + text.hex() if text is not None else op[3]
        if op[0] == 12:
            who, flag = op[3].split("/")
            shown = "%s/%s" % (frozen_user(who, SETS[op[4]] or 0).hex(), flag)
        cells = [str(i), A.ACTIONS[op[0]], str(op[1]), op[2], shown, *map(str, op[4:])]
        rows.append(cells + run_case(m, state, op))
    return rows


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def summary(rows):
    out = {}
    for r in rows:
        by = out.setdefault(r[1], {})
        by[r[13]] = by.get(r[13], 0) + 1
    return {"cases": len(rows), "outcomes": {k: dict(sorted(v.items())) for k, v in out.items()}}


MUTATIONS = [
    ("full name limit 50 -> 49 (0x2c541c2)", {0x2C541C5: 0xCE, 0x2C541C9: 0xCE}),
    ("full name set test inverted (jno -> jo at 0x2c541bc)", {0x2C541BC: 0x70}),
    ("text limit 0x65 -> 0x64 (0x2948a66)", {0x2948A69: 0x64}),
    ("share: chain 3 -> 2 (0x2c588d1)", {0x2C588D7: 0x02}),
    ("share: legacy bound 195 -> 196 (0x2c588c8)", {0x2C588CB: 0xC4}),
    ("share: equal allowed (jbe -> jb at 0x2c58908)", {0x2C58908: 0x72}),
    ("enable: status 1 -> 0 (0x2c56c60)", {0x2C56C62: 0x00}),
    ("enable: old set kept (tag 1 -> 0 at 0x2c56d43)", {0x2C56D48: 0x00}),
    ("freeze: cap 999 -> 998 (0x3c4a5b6)", {0x3C4A5BA: 0xE6}),
    ("freeze: flag test inverted (je -> jne at 0x3c4a5b4)", {0x3C4A5B4: 0x75}),
    ("freeze: cancel when unfreezing (je -> jne at 0x2c55098)", {0x2C55099: 0x85}),
    ("revoke: nonempty test inverted (je -> jne at 0x2c57a2e)", {0x2C57A2E: 0x75}),
    ("disable: first pair skipped (xor r12d,r12d -> mov r12b,8 at 0x2c536dc)", {0x2C536DC: 0x41, 0x2C536DD: 0xB4, 0x2C536DE: 0x08}),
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
