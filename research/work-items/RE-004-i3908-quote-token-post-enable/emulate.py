#!/usr/bin/env python3
"""RE-004 #3908: what spotDeploy's enableQuoteToken arm 0x2c52d30 does after the enable, from #115 bytes.

Once 0x3c497c0 has answered 0x1a2 (0x2c53151), the arm continues at 0x2c5315d with the token
word at exchange +0x88 (`native` below; its Option tag at +0x80 was tested at the entry):

  0x3c47ae0 (slot 0x64e7cd0)  first pair listed for `native` quoted in the new quote token
  none:
    0x3c49df0 (slot 0x64e7ce0)  first pair listed for `native` quoted in USDC
    0x2cac7d0                   its spot price (slot 0x64e4e90 -> 0x3c11570) / 10^(wei - sz) in
                                f64, or 2.0 (0x458eb0) when there is no USDC pair
    0x4303f20 (slot 0x64e7ce8)  f64 -> 16-byte decimal (0x5c43c60), else tag 0xb0
    0x2c53850(out, exchange, &zero20, &(native, quote), &px)   registers the pair (stubbed)
    0x2cac8c0                   copies the result; any tag but 0x1a2 is returned
  0x420e860 (slot 0x64e7cd8)  reserve accumulator (exchange +0x4038) of native's USDC pair ->
                              (pair native/quote, quantity / 100, value +0x10, value +0x40)
  0x420e760 (slot 0x64e6b48)  the new value
  0x3ce39d0                   inserted under the native/quote pair; the arm answers 0x1a2

Everything runs from #115 bytes except the pair registration 0x2c53850 (2,363 B, stubbed at its
ABI boundary with its arguments recorded) and, as in RE-004-i3908-quote-token-enable-arm, the
stake requirement 0x2c59480 and the spot price slot 0x64e4e90. The stub answers the case's tag;
in mode `add` it also appends the pair (native, quote) to SpotMeta's pairs and to native's
listed pairs, a stand-in for what a registration is expected to leave (not established here).
The LazyLock state dword 0x64f01d8 (tested by 0x420e760 and 0x2cac8c0) is served as 0, the
std futex Once COMPLETE value, so the build-mode Once::call is not entered.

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
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "arm_packet", ROOT / "research/work-items/RE-004-i3908-quote-token-enable-arm/emulate.py")
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)

REGISTER = 0x2C53850                   # direct call at 0x2c533d7
POST_ROOTS = (0x3C47AE0, 0x3C49DF0, 0x2CAC7D0, 0x4303F20, 0x2CAC8C0, 0x420E860, 0x420E760, 0x3CE39D0)
POST_SLOTS = {0x64E7CD0: 0x3C47AE0, 0x64E7CD8: 0x420E860, 0x64E6B48: 0x420E760,
              0x64E7CE0: 0x3C49DF0, 0x64E7CE8: 0x4303F20}
ONCE_STATE = 0x64F01D8
M64 = P.M64
I64_MIN = P.I64_MIN
EXCH = P.EXCH
RES = EXCH + 0x4038
RBUF = P.H + 0x34000                   # deque buffer
LEAF = P.H + 0x36000                   # B-tree nodes (leaf 0x380 bytes, internal 0x3e0)
EXTRA_LINKED = P.H + 0x38000           # native's listed pairs, rewritten
VAL = 0x48
INTERNAL_SIZE = 0x3E0

# native token (exchange +0x88): name, why
NATIVES = [1, 3, 4, 6, 2, 7, 8, 999]
# 1 PURR: USDC pair 0; 3 BQ: pair 2 quoted in DQ, USDC pair 3; 4 CQ: pair 4 quoted in DQ, no USDC
# pair; 6 EQ: no pairs; 2 AQ: USDC pair 1 (and itself a quote token); 7 FQ: listed 99 (past the
# pairs); 8 GQ: sz decimals 9 > USDC's 8; 999: past the token rows
QUOTES = [2, 5, 12, 13]                # AQ, DQ, NQ, LQ: each passes the arm's checks in base_U
MODES = ("add", "ok", "0x152", "0x11a")
NAN = 0x7FF8000000000001


def value(key, quantity=123456789, c_bits=None):
    c = struct.unpack("<Q", struct.pack("<d", 3.5))[0] if c_bits is None else c_bits
    time = struct.pack("<III", 19000 + key, 30, 500 + key)
    return (struct.pack("<QQQQ", 0x1000 + key, 0x2000 + key, c, 0x3000 + key) + time
            + b"\0" * 4 + struct.pack("<QQd", 40 + key, quantity, 0.25 + key))


def reserve_kind(kind):
    """The reserve accumulators: key -> 72-byte value, and the layout ('deque' or 'tree')."""
    if kind == "empty":
        return {}, "deque"
    q = {"q": 123456789, "q99": 99, "qmax": M64}.get(kind, 123456789)
    c = {"c12": struct.unpack("<Q", struct.pack("<d", 12.5))[0], "cnan": NAN}.get(kind)
    entries = {k: value(k, q, c) for k in (0, 1, 3)}
    entries[2] = value(2)                       # already present at BQ/DQ: replaced or kept
    if kind == "tree32":                        # 32 entries: 0x3ce39d0 keeps the tree form
        entries.update({k: value(k) for k in range(100, 128)})
    return entries, "deque" if kind not in ("tree", "tree32") else "tree"


RESERVES = ("empty", "q", "q99", "qmax", "c12", "cnan", "tree", "tree32")
PRICES = {"p": 123456789, "0": 0, "max": M64}

OPS = ([(n, q, mode, r, "p") for n in NATIVES for q in QUOTES for mode in MODES for r in RESERVES]
       + [(n, q, "add", "q", p) for n in NATIVES for q in QUOTES for p in ("0", "max")])


class Done(Exception):
    pass


def setup(patches=None):
    img, m, state = P.setup(patches)
    rel = img.relative()
    closure = set(m.real)
    todo = []
    for f in POST_ROOTS:
        if f not in closure:
            closure.add(f)
            todo.append(f)
    while todo:
        f = todo.pop()
        start, end = img.exact_fde(f)
        for row in X.decode_range(img, start, end):
            target = None
            if row.op == "call":
                target = row.target
            elif row.op == "calli" and row.a[0] == "m" and row.a[1] is None and row.a[2] is None:
                slot = row.a[4]
                if slot in P.SERVED or slot not in rel:
                    continue
                target = rel[slot]
                m.memory.statics[slot] = target
            if target is None or target in closure or target in (P.STAKE, P.PRICE, REGISTER):
                continue
            try:
                img.exact_fde(target)
            except X.EvidenceError:
                continue
            closure.add(target)
            todo.append(target)
    for slot, target in POST_SLOTS.items():
        if not (rel[slot] == target):
            raise AssertionError(hex(slot))
        m.memory.statics[slot] = target
    m.memory.statics[ONCE_STATE] = 0
    m.real = frozenset(closure)

    def register(mm):
        if mm.regs[X.RSI] != EXCH:
            raise X.Halt("register on another exchange")
        args = mm.memory.bytes_at(mm.regs[X.RDX], 20)
        native, quote = struct.unpack("<QQ", mm.memory.bytes_at(mm.regs[X.RCX], 16))
        px = mm.memory.bytes_at(mm.regs[X.R8], 16)
        state["register"] = "%d/%d/%s/%s" % (native, quote, px.hex(), args.hex())
        out = mm.regs[X.RDI]
        mm.memory.put_bytes(out, bytes(0x70))
        mode = state["mode"]
        if mode in ("ok", "add"):
            mm.memory.write(out, 2, 0x1A2)
            if mode == "add":
                add_pair(mm.memory, native, quote)
        else:
            mm.memory.write(out, 2, int(mode, 16))
        mm.regs[X.RAX] = out
    m.calls[REGISTER] = register

    # the stake stub and price slot of the arm packet; prices per pair here
    def price(mm):
        if mm.regs[X.RDI] != EXCH + 0x80 or mm.regs[X.RDX] != EXCH + 0x3AD8:
            raise X.Halt("price slot arguments")
        pair = mm.regs[X.RSI]
        state["price_pairs"].append(pair)
        mm.regs[X.RAX] = state["prices"].get(pair, state["base_price"])
    m.slots[P.PRICE] = price

    # P.setup wrapped m.step to stop at 0x2c5315d; wrap the plain step instead so the arm runs
    # to its return
    plain = X.Machine.step.__get__(m, X.Machine)

    def step(row):
        if row.va == P.AFTER_ENABLE:       # 0x2c5315d: the enable answered 0x1a2
            state["enabled"] = True
            state["asked_before"] = len(state["price_pairs"])
        return plain(row)
    m.step = step
    return img, m, state


def add_pair(mem, native, quote):
    n = mem.read(EXCH + 0xA0, 8)
    mem.put_bytes(P.PAIRS + 32 * n, struct.pack("<QQQQ", native, quote, 0, 0))
    mem.write(EXCH + 0xA0, 8, n + 1)
    mem.write(EXCH + 0x90, 8, n + 1)
    if native < len(P.TOKENS):
        row = P.ROWS + P.ROW * native
        count = mem.read(row + 0x60, 8)
        old = mem.read(row + 0x58, 8)
        listed = [mem.read(old + 8 * j, 8) for j in range(count)] + [n]
        for j, p in enumerate(listed):
            mem.write(EXTRA_LINKED + 8 * j, 8, p)
        mem.write(row + 0x58, 8, EXTRA_LINKED)
        mem.write(row + 0x60, 8, len(listed))


def put_reserves(mem, entries, layout):
    keys = sorted(entries)
    if layout == "deque":
        cap = 8
        for i, k in enumerate(keys):
            mem.put_bytes(RBUF + 0x50 * i, struct.pack("<Q", k) + entries[k])
        for i, v in enumerate((cap, RBUF if cap else 8, 0, len(keys))):
            mem.write(RES + 8 * i, 8, v)
        return
    # node: parent +0, keys +0x8, values +0x60, parent index +0x378 (u16), length +0x37a (u16),
    # edges +0x380 (internal nodes); one leaf up to 11 keys, else a root over leaves of 10
    def node(at, items, parent=0, index=0):
        mem.put_bytes(at, bytes(INTERNAL_SIZE))
        mem.write(at, 8, parent)
        for i, k in enumerate(items):
            mem.write(at + 8 + 8 * i, 8, k)
            mem.put_bytes(at + 0x60 + VAL * i, entries[k])
        mem.write(at + 0x378, 2, index)
        mem.write(at + 0x37A, 2, len(items))
    if len(keys) <= 11:
        node(LEAF, keys)
        height = 0
    else:
        leaves = [keys[i:i + 10] for i in range(0, len(keys), 11)]
        seps = [keys[i + 10] for i in range(0, len(keys) - 11, 11)]
        if not (sum(map(len, leaves)) + len(seps) == len(keys) and len(leaves) == len(seps) + 1):
            raise AssertionError()
        node(LEAF, seps)
        for j, items in enumerate(leaves):
            at = LEAF + 0x400 * (j + 1)
            node(at, items, LEAF, j)
            mem.write(LEAF + 0x380 + 8 * j, 8, at)
        height = 1
    for i, v in enumerate((I64_MIN, LEAF, height, len(keys))):
        mem.write(RES + 8 * i, 8, v)


def read_reserves(mem):
    tag, a, b, n = (mem.read(RES + 8 * i, 8) for i in range(4))
    out = []
    if tag == I64_MIN:
        def walk(at, height):
            count = mem.read(at + 0x37A, 2)
            for i in range(count + 1):
                if height:
                    child = mem.read(at + 0x380 + 8 * i, 8)
                    if mem.read(child, 8) != at or mem.read(child + 0x378, 2) != i:
                        raise X.Halt("tree parent link")
                    walk(child, height - 1)
                if i < count:
                    out.append((mem.read(at + 8 + 8 * i, 8), mem.bytes_at(at + 0x60 + VAL * i, VAL)))
        walk(a, b)
        if len(out) != n:
            raise X.Halt("tree length mismatch")
        form = "tree"
    else:
        for j in range(n):
            at = a + 0x50 * ((b + j) % tag)
            out.append((mem.read(at, 8), mem.bytes_at(at + 8, VAL)))
        form = "deque"
    return form, out


def show_value(v):
    a, b, c, last = struct.unpack_from("<QQQQ", v, 0)
    tdate = struct.unpack_from("<I", v, 0x20)[0]
    time = v[0x20:0x2C].hex() if tdate else "none"
    spot, qty, scalar = struct.unpack_from("<QQQ", v, 0x30)
    return "%x/%x/%016x/%x/%s/%d/%d/%016x" % (a, b, c, last, time, spot, qty, scalar)


def run_case(m, state, op, index):
    native, quote, mode, reserve, base_price = op
    st = P.STATES[0]                     # base_U
    P.put_state(m, state, st)
    mem = m.memory
    mem.write(EXCH + 0x88, 8, native)
    entries, layout = reserve_kind(reserve)
    put_reserves(mem, entries, layout)
    mem.put_bytes(P.OUT, b"\xa5" * 0x80)
    when = P.time_for(index)
    mem.put_bytes(EXCH + 0x60, when)
    # the quote token's USDC pair answers 1.0 (its scale); every other pair the base price
    pairs = P.pairs_of(st)
    usdc = [i for i, (b, q) in enumerate(pairs) if b == quote and q == 0][0]
    state.update(stake="-", stake_tag=0x1A2, price_pairs=[], enable=False, enabled=False,
                 register="-", mode=mode, prices={usdc: P.scale_of(quote)},
                 base_price=PRICES[base_price], price=None, asked_before=0)
    try:
        m.run(P.ENTRY, {X.RDI: P.OUT, X.RSI: EXCH, X.RDX: P.ADDR, X.RCX: quote, X.R8: 0})
    except X.Panicked as exc:
        outcome = "panic:" + str(exc)
    else:
        outcome = "%#x" % mem.read(P.OUT, 2)
    asked = ",".join(map(str, state["price_pairs"][state["asked_before"]:])) or "-"
    if outcome.startswith("panic:"):
        res = "-"
    else:
        form, rows = read_reserves(mem)
        after = dict(rows)
        if len(after) != len(rows) or [k for k, _ in rows] != sorted(after):
            raise X.Halt("reserve keys not strictly ascending")
        changed = ["%d=%s" % (k, show_value(v)) for k, v in rows if entries.get(k) != v]
        changed += ["%d=removed" % k for k in sorted(entries) if k not in after]
        res = "%s:%d:%s" % (form, len(rows), ";".join(changed) or "-")
    return (str(int(state["enabled"])), outcome, state["register"], asked, res)


HEADER = ["case", "native", "quote", "register_mode", "reserves", "base_price_kind", "base_price",
          "enabled", "outcome", "register_call", "post_price_pairs", "reserves_after"]
# reserves_after: form (deque or tree), entry count, then the entries new or changed against the
# case's reserves (reserves.tsv), or "-"


def table(patches=None):
    _, m, state = setup(patches)
    rows = []
    for index, op in enumerate(OPS):
        got = run_case(m, state, op, index)
        rows.append([str(index), str(op[0]), str(op[1]), op[2], op[3], op[4], str(PRICES[op[4]]), *got])
    return rows


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def reserves_table():
    lines = ["reserves\tlayout\tkey\tvalue"]
    for kind in RESERVES:
        entries, layout = reserve_kind(kind)
        for k in sorted(entries):
            lines.append("%s\t%s\t%d\t%s" % (kind, layout, k, show_value(entries[k])))
        if not entries:
            lines.append("%s\t%s\t-\t-" % (kind, layout))
    return "\n".join(lines) + "\n"


def summary(rows):
    out, reg = {}, {}
    for r in rows:
        out[r[8]] = out.get(r[8], 0) + 1
        if r[9] != "-":
            reg[r[3]] = reg.get(r[3], 0) + 1
    written = {}
    for r in rows:
        if r[11] != "-":
            form, _, changed = r[11].split(":", 2)
            key = "%s %s" % (form, "unchanged" if changed == "-" else "written")
            written[key] = written.get(key, 0) + 1
    return {"cases": len(rows), "outcomes": dict(sorted(out.items())), "register_calls": dict(sorted(reg.items())),
            "reserves_after": dict(sorted(written.items()))}


MUTATIONS = [
    ("0x3c47ae0 answer inverted (jne -> je at 0x2c53172)", {0x2C53173: 0x84}),
    ("0x420e860 Some test inverted (jne -> je at 0x2c531a3)", {0x2C531A4: 0x84}),
    ("0x420e760 Ok test inverted (jne -> je at 0x2c531de)", {0x2C531DF: 0x84}),
    ("registration tag test inverted (jne -> je at 0x2c53396)", {0x2C53397: 0x84}),
    ("copy tag test inverted (je -> jne at 0x2c533fe)", {0x2C533FF: 0x85}),
    ("maxsd floor 10.0 -> minsd (0x420e7bb)", {0x420E7BD: 0x5D}),
    ("quantity / 100 shift 2 -> 3 (0x420ea13)", {0x420EA13: 0x03}),
    ("USDC test of 0x420e860 against 1 (0x420e8d6)", {0x420E8D6: 0x01}),
]


def self_test():
    base = render(table())
    expected = (HERE / "cases.tsv").read_text()
    status = 0
    if base != expected:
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
    files = {"cases.tsv": render(rows), "reserves.tsv": reserves_table(),
             "summary.json": json.dumps(summary(rows), indent=1, sort_keys=True) + "\n"}
    if a.write:
        for name, text in files.items():
            (HERE / name).write_text(text)
        print(json.dumps(summary(rows), sort_keys=True))
        return 0
    bad = [n for n, t in files.items() if (HERE / n).read_text() != t]
    print("verify:", "ok" if not bad else "differs: " + ", ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
