#!/usr/bin/env python3
"""RE-004 #3908: spotDeploy's enableQuoteToken arm 0x2c52d30, run from node #115 bytes.

0x2c52d30 (FDE ..0x2c53543) is called from spotDeploy's handler 0x2948700 (arm 14, override 0)
and from 0x28cf50e (override 1). Arguments: rdi out, rsi exchange, rdx the sender's address
(20 bytes), rcx the token, r8b the override. Before it calls SpotMeta's enable 0x3c497c0
(RE-004-i3908-quote-token-status) it checks, in order:

  exchange +0x80 (byte)                      -> 0x10a
  token < SpotMeta rows                     (panic l1/src/spot_meta.rs:119:33)
  first listed pair quoted in USDC           -> 0xee "quote token must have USDC pair"
                                            (an index past the pairs panics at 590:25)
  quote tokens of the sender (0x451eae0 + 0x22c08f0) minus this token (0x243eea0) must be empty
                                             -> 0xee "can deploy at most one quote token"
  stake requirement 0x2c59480(out, exchange, sender, additional)
  pair < books (+0x3ae0/+0x3ae8, 0x120 B)   (panic l1/src/books.rs:14:16)
  best of both book sides 0x22f6600 (book +0xa8): side A, price, side B, price
                                             -> 0xee "quote token has empty book side"
                                             -> 0xee "quote token price too far from 1"

Everything runs from #115 bytes except two callees stubbed at their ABI boundary, whose
arguments are recorded: the stake requirement 0x2c59480 (modelled by
src/exchange/src/stake_requirement.rs, RE-010-node115-exchange-spot-stake) answers the tag the
case chooses, and the spot price slot 0x64e4e90 -> 0x3c11570 (RE-004-node115-vlm-accounting
spot-books) answers the price the case chooses. Python serves the allocator slots, memcpy and
the panic entries. The run stops at 0x2c5315d, after 0x3c497c0 returned 0x1a2.

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

ENTRY, ENTRY_END = 0x2C52D30, 0x2C53543
ENABLE = 0x3C497C0
AFTER_ENABLE = 0x2C5315D          # 0x3c497c0 answered 0x1a2; next is 0x64e7cd0
STAKE = 0x2C59480                  # direct call at 0x2c52f4d
PRICE_SLOT, PRICE = 0x64E4E90, 0x3C11570
SCALE_SLOT, ENABLE_SLOT = 0x64E7168, 0x64E7CC8
ROOTS = (0x2C94F00, 0x451EAE0, 0x22C08F0, 0x243EEA0, 0x22F6600, 0x3C49360, ENABLE,
         0x2444C50, 0x2476150, 0x36C8430)
EPOCH_SLOT = 0x64E4E38             # 0x22c08f0 loads it into rbx and calls 0x36c8430 through it
I64_MIN = 1 << 63
M64 = (1 << 64) - 1

H = X.HEAP_BASE
EXCH = H + 0x10000                 # 0x4100 bytes
EXCH_SIZE = 0x4100
PAIRS = H + 0x20000
ROWS = H + 0x21000
LINKED = H + 0x24000
NAMES = H + 0x26000
BOOKS = H + 0x27000
LEVELS = H + 0x29000
EPOCHS = H + 0x2A000
VALIDATORS = H + 0x2A200
QBUF = H + 0x30000
SBUF = H + 0x31000
ADDR = H + 0x32000
OUT = H + 0x33000
BUMP = H + 0x100000
ROW = 0x158
BOOK = 0x120
LEVEL = 0x88
EPOCH = (1 << 33) + 13

ALLOC_SLOTS = {0x64DF480: "alloc", 0x64DF490: "not expected", 0x64DF4A0: "dealloc",
               0x64DF580: "aligned realloc", 0x64DF588: "realloc", 0x64DF590: "aligned alloc"}
PANIC_SLOTS = (0x64DF4C0, 0x64DF570, 0x64DF620, 0x64DF6B8, 0x64DF730, 0x64DF770, 0x64DF830,
               0x64DF848)
MEMCPY, MEMMOVE = 0x64DF508, 0x64DF568
SERVED = set(ALLOC_SLOTS) | set(PANIC_SLOTS) | {MEMCPY, MEMMOVE, PRICE_SLOT}

USERS = {"U": bytes([0x11]) * 20, "V": bytes([0x22]) * 20, "Z": bytes(20)}

# token rows: name, sz decimals (+0x48), wei decimals (+0x49), listed pairs (+0x58/+0x60),
# deployer trading fee share (+0x118), deployer (+0x142 flag, +0x143 address)
TOKENS = [
    ("USDC", 8, 8, [], 0, None),
    ("PURR", 0, 5, [0], 0, None),
    ("AQ", 2, 8, [1], 0, "U"),
    ("BQ", 0, 8, [2, 3], 0, "U"),      # a DQ-quoted pair, then a USDC pair
    ("CQ", 2, 8, [4], 0, "U"),         # only a DQ-quoted pair
    ("DQ", 2, 8, [5], 0, "V"),
    ("EQ", 2, 8, [], 0, None),         # no pair
    ("FQ", 2, 8, [99, 6], 0, None),    # first listed index past the pairs
    ("GQ", 9, 8, [7], 0, None),        # sz decimals above USDC's wei decimals
    ("HQ", 2, 8, [8], 0, None),        # its USDC pair is past the books in state "short"
    ("JQ", 2, 6, [9], 0, None),        # wei decimals 6 (0x3c497c0 refuses)
    ("KQ", 2, 8, [10], 1, "U"),        # a deployer fee share (0x3c497c0 refuses)
    ("NQ", 0, 8, [11], 0, None),
    ("LQ", 8, 8, [12], 0, "V"),        # scale 1
]
BASE_PAIRS = [(1, 0), (2, 0), (3, 5), (3, 0), (4, 5), (5, 0), (7, 0), (8, 0), (9, 0), (10, 0),
              (11, 0), (12, 0), (13, 0)]
EXTRA = {"aq": (6, 2), "bq": (6, 3), "nq": (6, 12), "lq": (6, 13)}

# name: user, extra quoted pairs, books, chain byte, AQ/DQ name, spot flag, status rows,
# sender is the active-epoch validator signer
STATES = [
    ("base_U", "U", [], "both", 3, "", 1, [], False),
    ("base_V", "V", [], "both", 3, "", 1, [], False),
    ("aq_U", "U", ["aq"], "both", 3, "", 1, [], False),
    ("aqbq_U", "U", ["aq", "bq"], "both", 3, "", 1, [], False),
    ("nq_U", "U", ["nq"], "both", 3, "", 1, [], False),
    ("nq_U_validator", "U", ["nq"], "both", 3, "", 1, [], True),
    ("nq_Z", "Z", ["nq"], "both", 3, "", 1, [], False),
    ("lq_V", "V", ["lq"], "both", 3, "", 1, [], False),
    ("chain2_V", "V", [], "both", 2, "", 1, [], False),
    ("usdt0_V", "V", [], "both", 3, "USDT0", 1, [], False),
    ("a_empty_U", "U", [], "a_empty", 3, "", 1, [], False),
    ("b_empty_U", "U", [], "b_empty", 3, "", 1, [], False),
    ("a_zero_U", "U", [], "a_zero", 3, "", 1, [], False),
    ("neg_keys_U", "U", [], "neg", 3, "", 1, [], False),
    ("short_U", "U", [], "short", 3, "", 1, [], False),
    ("off_U", "U", [], "both", 3, "", 0, [], False),
    ("aq_disabled_U", "U", ["aq"], "both", 3, "", 1, [(2, 1)], False),
]
PRICES = ("1", "1.2", "1.2+1", "0.8", "0.8-1", "0", "max")
OPS = ([(t, p, 0x1A2) for t in list(range(len(TOKENS))) + [999] for p in PRICES]
       + [(t, "1", 0x11A) for t in list(range(len(TOKENS))) + [999]])


def scale_of(token):
    if token >= len(TOKENS) or TOKENS[token][1] > 8:
        return 1
    return 10 ** (8 - TOKENS[token][1])


def price_of(kind, scale):
    return {"1": scale, "1.2": scale * 6 // 5, "1.2+1": scale * 6 // 5 + 1, "0.8": scale * 4 // 5,
            "0.8-1": (scale * 4 // 5 - 1) & M64, "0": 0, "max": M64}[kind]


def time_for(index):
    # exchange +0x60/+0x68: a date word, 60 and nanoseconds (the layout of RE-010 spot-stake)
    return struct.pack("<III", 20000 + index % 97, 60, 1000 + index)


class Stop(Exception):
    pass


def setup(patches=None):
    img = X.load_image()
    m = X.Machine(img, patches)
    rel = img.relative()
    closure = {ENTRY, *ROOTS}
    todo = list(ROOTS)
    while todo:
        f = todo.pop()
        start, end = img.exact_fde(f)
        for row in X.decode_range(img, start, end):
            target = None
            if row.op == "call":
                target = row.target
            elif row.op == "calli" and row.a[0] == "m" and row.a[1] is None and row.a[2] is None:
                slot = row.a[4]
                if slot in SERVED or slot not in rel:
                    continue
                target = rel[slot]
                m.memory.statics[slot] = target
            if target is None or target in closure or target in (STAKE, PRICE):
                continue
            try:
                img.exact_fde(target)
            except X.EvidenceError:
                continue
            closure.add(target)
            todo.append(target)
    for slot in (SCALE_SLOT, ENABLE_SLOT, EPOCH_SLOT):
        m.memory.statics[slot] = rel[slot]
    assert rel[SCALE_SLOT] == 0x3C49360 and rel[ENABLE_SLOT] == ENABLE and rel[EPOCH_SLOT] == 0x36C8430 and rel[PRICE_SLOT] == PRICE
    m.real = frozenset(closure)
    state = {"bump": BUMP}

    def alloc(mm):
        at = (state["bump"] + 15) & ~15
        state["bump"] = at + max(mm.regs[X.RDI], 1)
        mm.regs[X.RAX] = at

    def realloc(mm):
        old, new = mm.regs[X.RDI], mm.regs[X.RSI]
        at = (state["bump"] + 15) & ~15
        state["bump"] = at + max(new, 1)
        mm.memory.copy(at, old, new)
        mm.regs[X.RAX] = at

    def dealloc(mm):
        pass

    def memcpy(mm):
        mm.memory.copy(mm.regs[X.RDI], mm.regs[X.RSI], mm.regs[X.RDX])
        mm.regs[X.RAX] = mm.regs[X.RDI]

    hooks = {0x64DF480: alloc, 0x64DF590: alloc, 0x64DF4A0: dealloc, 0x64DF588: realloc,
             0x64DF580: realloc}
    for slot, hook in hooks.items():
        m.memory.statics[slot] = rel[slot]
        m.slots[rel[slot]] = hook
    m.memory.statics[0x64DF490] = rel[0x64DF490]

    def unexpected(mm):
        raise X.Halt("unexpected allocator slot 0x64df490")
    m.slots[rel[0x64DF490]] = unexpected
    for n, slot in enumerate((MEMCPY, MEMMOVE)):
        fake = 0x7E0000000 + 0x100 * n
        m.memory.statics[slot] = fake
        m.slots[fake] = memcpy

    def panic(slot):
        def hook(mm):
            if slot == 0x64DF620:
                path, line, col = img.location(mm.regs[X.RDX], rel)
                raise X.Panicked("bounds %s:%d:%d" % (path, line, col))
            if slot in (0x64DF830, 0x64DF848):
                path, line, col = img.location(mm.regs[X.RDI], rel)
                raise X.Panicked("panic %s:%d:%d" % (path, line, col))
            raise X.Panicked("panic slot %#x" % slot)
        return hook

    for slot in PANIC_SLOTS:
        m.memory.statics[slot] = rel[slot]
        m.slots[rel[slot]] = panic(slot)

    def stake(mm):
        if mm.regs[X.RSI] != EXCH:
            raise X.Halt("stake check on another exchange")
        user = mm.memory.bytes_at(mm.regs[X.RDX], 20)
        name = [k for k, v in USERS.items() if v == user]
        state["stake"] = "%s/%d" % (name[0] if name else user.hex(), mm.regs[X.RCX] & 0xFF)
        out = mm.regs[X.RDI]
        mm.memory.put_bytes(out, bytes(0x70))
        mm.memory.write(out, 2, state["stake_tag"])
        mm.regs[X.RAX] = out
    m.calls[STAKE] = stake

    def price(mm):
        if mm.regs[X.RDI] != EXCH + 0x80 or mm.regs[X.RDX] != EXCH + 0x3AD8:
            raise X.Halt("price slot arguments")
        state["price_pairs"].append(mm.regs[X.RSI])
        mm.regs[X.RAX] = state["price"]
    m.memory.statics[PRICE_SLOT] = PRICE
    m.slots[PRICE] = price

    plain = m.step

    def step(row):
        if row.va == AFTER_ENABLE:
            raise Stop()
        if row.va == ENABLE:
            state["enable"] = True
        return plain(row)

    m.step = step
    return img, m, state


def put_quote(mem, at, items):
    for j, (k, v) in enumerate(items):
        mem.put_bytes(QBUF + 16 * j, struct.pack("<QB7x", k, v))
    for i, v in enumerate((len(items), QBUF if items else 8, 0, len(items))):
        mem.write(at + 8 * i, 8, v)


def put_samples(mem, at):
    for i, v in enumerate((0, 8, 0, 0)):
        mem.write(at + 8 * i, 8, v)


def read_quote(mem):
    tag, buf, head, length = (mem.read(EXCH + 0x378 + 8 * i, 8) for i in range(4))
    if tag == I64_MIN:
        raise X.Halt("status map became a tree")
    return ",".join("%d=%d" % (mem.read(buf + 16 * ((head + j) % tag), 8),
                               mem.read(buf + 16 * ((head + j) % tag) + 8, 1))
                    for j in range(length)) or "-"


def read_samples(mem):
    tag, buf, head, length = (mem.read(EXCH + 0x358 + 8 * i, 8) for i in range(4))
    if tag == I64_MIN:
        raise X.Halt("first-enabled map became a tree")
    return ",".join("%d=%s" % (mem.read(buf + 24 * ((head + j) % tag), 8),
                               mem.bytes_at(buf + 24 * ((head + j) % tag) + 8, 12).hex())
                    for j in range(length)) or "-"


def pairs_of(st):
    return BASE_PAIRS + [EXTRA[e] for e in st[2]]


def put_state(m, state, st):
    name, user, extra, books, chain, rename, flag, status, validator = st
    mem = m.memory
    mem.reset(0x110000)
    state["bump"] = BUMP
    mem.put_bytes(EXCH, bytes(EXCH_SIZE))
    pairs = pairs_of(st)
    for i, (base, quote) in enumerate(pairs):
        mem.put_bytes(PAIRS + 32 * i, struct.pack("<QQQQ", base, quote, 0, 0))
    for i, (tname, sz, wei, linked, fee, deployer) in enumerate(TOKENS):
        row = ROWS + ROW * i
        mem.put_bytes(row, bytes(ROW))
        text = (rename if rename and tname in ("AQ", "DQ") else tname).encode()
        mem.put_bytes(NAMES + 0x20 * i, text)
        mem.write(row + 0x38, 8, NAMES + 0x20 * i)
        mem.write(row + 0x40, 8, len(text))
        mem.write(row + 0x48, 1, sz)
        mem.write(row + 0x49, 1, wei)
        for j, p in enumerate(linked):
            mem.write(LINKED + 0x100 * i + 8 * j, 8, p)
        mem.write(row + 0x58, 8, LINKED + 0x100 * i)
        mem.write(row + 0x60, 8, len(linked))
        mem.write(row + 0x118, 8, fee)
        mem.write(row + 0x142, 1, int(deployer is not None))
        mem.put_bytes(row + 0x143, USERS[deployer] if deployer else bytes(20))
    mem.write(EXCH + 0x80, 1, flag)
    for i, v in enumerate((len(pairs), PAIRS, len(pairs), len(TOKENS), ROWS, len(TOKENS))):
        mem.write(EXCH + 0x90 + 8 * i, 8, v)
    mem.write(EXCH + 0xB9A, 1, chain)
    put_quote(mem, EXCH + 0x378, status)
    put_samples(mem, EXCH + 0x358)
    # books: one per pair (8 in state "short"); sides at +0xa8 and +0xc8, a VecDeque of
    # 0x88-byte levels whose first word is the price key (RE-006-node115-orderbook-best-prices)
    nbooks = 8 if books == "short" else len(pairs)
    keys = {"both": (5, 6), "a_empty": (None, 6), "b_empty": (5, None), "a_zero": (0, 6),
            "neg": (-5, -6), "short": (5, 6)}[books]
    for b in range(nbooks):
        at = BOOKS + BOOK * b
        mem.put_bytes(at, bytes(BOOK))
        for s, key in enumerate(keys):
            side = at + 0xA8 + 0x20 * s
            if key is None:
                for i, v in enumerate((0, 8, 0, 0)):
                    mem.write(side + 8 * i, 8, v)
                continue
            level = LEVELS + 0x200 * b + 0x100 * s
            mem.put_bytes(level, bytes(LEVEL))
            mem.write(level, 8, key & M64)
            for i, v in enumerate((1, level, 0, 1)):
                mem.write(side + 8 * i, 8, v)
    mem.write(EXCH + 0x3AE0, 8, BOOKS)
    mem.write(EXCH + 0x3AE8, 8, nbooks)
    # validator snapshots at +0x3f08 (layout of RE-010-node115-exchange-spot-stake)
    store = EXCH + 0x3F08
    mem.write(store + 0x58, 8, EPOCH)
    if validator:
        for i, v in enumerate((1, EPOCHS, 0, 1)):
            mem.write(store + 8 * i, 8, v)
        for i, v in enumerate((EPOCH, 1, VALIDATORS, 0, 1)):
            mem.write(EPOCHS + 8 * i, 8, v)
        mem.put_bytes(VALIDATORS, bytes(0x60))
        mem.put_bytes(VALIDATORS + 0x40, USERS[user])
    mem.put_bytes(ADDR, USERS[user])


def run_case(m, state, st, op, index):
    token, kind, stake_tag = op
    put_state(m, state, st)
    mem = m.memory
    mem.put_bytes(OUT, b"\xa5" * 0x80)
    when = time_for(index)
    mem.put_bytes(EXCH + 0x60, when)
    scale = scale_of(token)
    state.update(stake="-", stake_tag=stake_tag, price=price_of(kind, scale), price_pairs=[],
                 enable=False)
    try:
        m.run(ENTRY, {X.RDI: OUT, X.RSI: EXCH, X.RDX: ADDR, X.RCX: token, X.R8: 0})
    except X.Panicked as exc:
        outcome = "panic:" + str(exc)
    except Stop:
        outcome = "enabled"
    else:
        tag = mem.read(OUT, 2)
        if tag == 0xEE:
            text = mem.bytes_at(mem.read(OUT + 8, 8), mem.read(OUT + 0x10, 8)).decode()
            outcome = "0xee:" + text
        else:
            outcome = "%#x" % tag
    pairs = ",".join(map(str, state["price_pairs"])) or "-"
    if outcome.startswith("panic:"):
        return (outcome, state["stake"], pairs, str(int(state["enable"])), "-", "-", when.hex())
    return (outcome, state["stake"], pairs, str(int(state["enable"])), read_quote(mem),
            read_samples(mem), when.hex())


HEADER = ["case", "state", "token", "price_kind", "price", "stake_tag", "outcome", "stake_call",
          "price_pairs", "enable_called", "status_after", "first_enabled_after", "time"]


def table(patches=None):
    _, m, state = setup(patches)
    rows = []
    index = 0
    for st in STATES:
        for op in OPS:
            got = run_case(m, state, st, op, index)
            rows.append([str(index), st[0], str(op[0]), op[1], str(state["price"]),
                         "%#x" % op[2], *got])
            index += 1
    return rows


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def state_table():
    lines = ["token\tname\tsz_decimals\twei_decimals\tlisted_pairs\tfee_share\tdeployer"]
    for i, (name, sz, wei, linked, fee, dep) in enumerate(TOKENS):
        lines.append("%d\t%s\t%d\t%d\t%s\t%d\t%s" % (i, name, sz, wei,
                                                    ",".join(map(str, linked)) or "-", fee, dep or "-"))
    lines.append("")
    lines.append("pair\tbase\tquote")
    for i, (b, q) in enumerate(BASE_PAIRS):
        lines.append("%d\t%d\t%d" % (i, b, q))
    lines.append("")
    lines.append("extra\tbase\tquote")
    for k, (b, q) in EXTRA.items():
        lines.append("%s\t%d\t%d" % (k, b, q))
    lines.append("")
    lines.append("user\taddress")
    for k, v in USERS.items():
        lines.append("%s\t%s" % (k, v.hex()))
    lines.append("")
    lines.append("state\tuser\textra\tbooks\tchain\trename\tspot_flag\tstatus\tvalidator")
    for name, user, extra, books, chain, rename, flag, status, validator in STATES:
        lines.append("%s\t%s\t%s\t%s\t%d\t%s\t%d\t%s\t%d" % (
            name, user, ",".join(extra) or "-", books, chain, rename or "-", flag,
            ",".join("%d=%d" % r for r in status) or "-", int(validator)))
    return "\n".join(lines) + "\n"


def summary(rows):
    out = {}
    for r in rows:
        key = r[6] if r[6].startswith(("0xee", "panic")) else r[6].split(":")[0]
        out[key] = out.get(key, 0) + 1
    stake = {}
    for r in rows:
        if r[7] != "-":
            stake[r[7]] = stake.get(r[7], 0) + 1
    return {"cases": len(rows), "outcomes": dict(sorted(out.items())), "stake_calls": dict(sorted(stake.items()))}


MUTATIONS = [
    ("exchange +0x80 test inverted (je -> jne)", {0x2C52D61: 0x85}),
    ("USDC pair quote compared with 1", {0x2C52DF6: 0x01}),
    ("deployer set test inverted (je -> jne)", {0x2C52EF6: 0x75}),
    ("additional stake 3*removed-1 (inc -> dec)", {0x2C52F43: 0xC9}),
    ("side A test inverted (je -> jne)", {0x2C52FAA: 0x85}),
    ("upper bound compare reversed (jae -> jb)", {0x2C5304A: 0x72}),
    ("side B test inverted (je -> jne)", {0x2C53072: 0x85}),
    ("lower bound compare reversed (jae -> jb)", {0x2C530FF: 0x72}),
    ("books bound jae -> jbe", {0x2C52F69: 0x86}),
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
    files = {"cases.tsv": render(rows), "states.tsv": state_table(),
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
