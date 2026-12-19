#!/usr/bin/env python3
"""RE-004 #3908: what writes quote_token_to_status, run from node #115 bytes.

quote_token_to_status (+0x2e8 of SpotMeta, +0x378 of the exchange) decides which tokens pay
spotSend's new-account fee (RE-004-i3908-spot-send-fee-paid). Its two writers are run here:

- 0x3c497c0 (FDE ..0x3c49dee, slot 0x64e7cc8): SpotMeta's enable. Called by spotDeploy's
  enableQuoteToken arm (0x2c52d30 from 0x29489a2, override 0) and by 0x28cf50e (override 1).
  Arguments: rdi out, rsi SpotMeta, rdx token, rcx a 12-byte value (the caller copies exchange
  +0x60/+0x68), r8b override.
- 0x2c53550 (FDE ..0x2c5384a): spotDeploy's disableQuoteToken arm (from 0x2948bb4).
  Arguments: rdi out, rsi exchange, rdx token. Once the status is written it collects the spot
  pairs quoted in the token (0x235feb0) and cancels their orders; the run stops at the loop head
  0x2c536f0 when that list is not empty and reports it.

Everything they reach runs from #115 bytes (the map entry 0x3cd8900, the ring searches
0x4556d70/0x4551b00, the tree/ring conversions, 0x3f19b30, 0x454c060, ...). Python serves only
the allocator slots, memcpy/memmove and the panic entries.

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

ENABLE, ENABLE_END = 0x3C497C0, 0x3C49DEE
DISABLE, DISABLE_END = 0x2C53550, 0x2C5384A
DISABLE_LOOP = 0x2C536F0          # first instruction of the per-pair cancel loop
COLLECT = 0x235FEB0               # pairs quoted in the token
I64_MIN = 1 << 63

H = X.HEAP_BASE
EXCH = H + 0x10000
META = EXCH + 0x90
PAIRS = H + 0x20000
ROWS = H + 0x21000
LINKED = H + 0x23000
QBUF = H + 0x30000
SBUF = H + 0x31000
SAMPLE = H + 0x32000
OUT = H + 0x33000
BUMP = H + 0x100000
ROW = 0x158

# slots served by Python
ALLOC_SLOTS = {0x64DF480: "alloc", 0x64DF490: "not expected", 0x64DF4A0: "dealloc",
               0x64DF580: "aligned realloc", 0x64DF588: "realloc", 0x64DF590: "aligned alloc"}
PANIC_SLOTS = (0x64DF4C0, 0x64DF570, 0x64DF620, 0x64DF6B8, 0x64DF730, 0x64DF770, 0x64DF830)
MEMCPY, MEMMOVE = 0x64DF508, 0x64DF568
SERVED = set(ALLOC_SLOTS) | set(PANIC_SLOTS) | {MEMCPY, MEMMOVE}

# token rows: (name, wei decimals, linked pair indices, deployer trading fee share)
TOKENS = [
    ("USDC", 8, [], 0),
    ("PURR", 5, [0], 0),
    ("AQ", 8, [1], 0),          # a USDC pair
    ("BQ", 8, [2, 3], 0),       # an AQ pair, then a USDC pair
    ("CQ", 8, [4], 0),          # only an AQ pair
    ("DQ", 8, [5], 1),          # a USDC pair and a deployer fee share
    ("EQ", 8, [], 0),           # no pair
    ("FQ", 8, [99, 6], 0),      # first linked index past the pairs
    ("GQ", 8, [6, 99], 0),      # a USDC pair before the bad index
    ("HQ", 6, [7], 0),          # wei decimals 6
]
PAIR_ROWS = [(1, 0), (2, 0), (3, 2), (3, 0), (4, 2), (5, 0), (8, 0), (9, 0)]
BIG = [(100 + i, 0) for i in range(64)]

QUOTE_STATES = {
    "q_empty": [], "q_on": [(2, 0)], "q_off": [(2, 1)], "q_mix": [(2, 1), (3, 0), (8, 0)],
    "q_off5": [(5, 1), (8, 1)], "q_big": BIG,
}
SAMPLE_STATES = {"s_empty": [], "s_has2": [(2, bytes(range(0x40, 0x4C)))],
                 "s_has3": [(3, bytes(range(0x60, 0x6C))), (8, bytes(range(0x70, 0x7C)))],
                 "s_big": [(100 + i, bytes([i + 1]) * 12) for i in range(64)]}


def states():
    out = []
    for q in QUOTE_STATES:
        for qform in ("deque", "tree"):
            if q == "q_big" and qform == "tree":
                continue        # one leaf holds at most 11 keys
            for s, sform in (("s_empty", "deque"), ("s_has2", "deque"), ("s_has2", "tree"),
                             ("s_has3", "tree")):
                out.append((q, qform, s, sform))
    out.append(("q_on", "deque", "s_big", "deque"))
    out.append(("q_empty", "tree", "s_big", "deque"))
    return out


OPS = ([("enable", t, o) for t in range(11) for o in (0, 1)] + [("enable", 1 << 63, 0)]
       + [("disable", t, 0) for t in (0, 1, 2, 3, 5, 8, 10, 100)])


class Image:
    pass


def setup(patches=None):
    img = X.load_image()
    m = X.Machine(img, patches)
    rel = img.relative()
    closure = {ENABLE, DISABLE, COLLECT}
    todo = [ENABLE, COLLECT]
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
                m.memory.statics[slot] = target      # a function pointer slot of #115 code
            if target is None or target in closure:
                continue
            try:
                img.exact_fde(target)
            except X.EvidenceError:
                continue
            closure.add(target)
            todo.append(target)
    m.real = frozenset(closure)
    state = {"bump": BUMP}

    def alloc(mm):
        # the jemalloc glue of #115: size in rdi (an alignment exponent in rsi for 0x64df590)
        at = (state["bump"] + 15) & ~15
        state["bump"] = at + max(mm.regs[X.RDI], 1)
        mm.regs[X.RAX] = at

    def realloc(mm):
        # old pointer in rdi, new size in rsi; the old size is not passed, so copy the new size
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
    for slot in (0x64DF490,):
        m.memory.statics[slot] = rel[slot]

        def unexpected(mm, slot=slot):
            raise X.Halt("unexpected allocator slot %#x" % slot)
        m.slots[rel[slot]] = unexpected
    for n, slot in enumerate((MEMCPY, MEMMOVE)):
        fake = 0x7E0000000 + 0x100 * n
        m.memory.statics[slot] = fake
        m.slots[fake] = memcpy

    def panic(slot):
        def hook(mm):
            if slot == 0x64DF620:
                path, line, col = img.location(mm.regs[X.RDX], rel)
                raise X.Panicked("bounds %s:%d:%d" % (path, line, col))
            if slot == 0x64DF830:
                path, line, col = img.location(mm.regs[X.RDI], rel)
                raise X.Panicked("panic %s:%d:%d" % (path, line, col))
            raise X.Panicked("panic slot %#x" % slot)
        return hook

    for slot in PANIC_SLOTS:
        m.memory.statics[slot] = rel[slot]
        m.slots[rel[slot]] = panic(slot)
    plain = m.step

    def step(row):
        if row.va == DISABLE_LOOP:
            raise Stop(m)
        return plain(row)

    m.step = step
    return img, m, state


class Stop(Exception):
    def __init__(self, m):
        super().__init__()
        rsp = m.regs[X.RSP]
        ptr, n = m.memory.read(rsp + 8, 8), m.regs[X.RBP] // 8
        self.pairs = [m.memory.read(ptr + 8 * i, 8) for i in range(n)]


def put_quote(mem, at, items, form):
    w = mem.write
    if form == "deque":
        for j, (k, v) in enumerate(items):
            mem.put_bytes(QBUF + 16 * j, struct.pack("<QB7x", k, v))
        for i, v in enumerate((len(items), QBUF if items else 8, 0, len(items))):
            w(at + 8 * i, 8, v)
        return
    leaf = bytearray(b"\x5a" * 0x70)
    struct.pack_into("<Q", leaf, 0, 0)
    for j, (k, v) in enumerate(items):
        struct.pack_into("<Q", leaf, 8 + 8 * j, k)
        leaf[0x64 + j] = v
    struct.pack_into("<H", leaf, 0x62, len(items))
    mem.put_bytes(QBUF, bytes(leaf))
    for i, v in enumerate((I64_MIN, QBUF if items else 0, 0, len(items))):
        w(at + 8 * i, 8, v)


def put_samples(mem, at, items, form):
    w = mem.write
    if form == "deque":
        for j, (k, v) in enumerate(items):
            mem.put_bytes(SBUF + 24 * j, struct.pack("<Q", k) + v + b"\0" * 4)
        for i, v in enumerate((len(items), SBUF if items else 8, 0, len(items))):
            w(at + 8 * i, 8, v)
        return
    leaf = bytearray(b"\x5a" * 0xE8)
    struct.pack_into("<Q", leaf, 0, 0)
    for j, (k, v) in enumerate(items):
        struct.pack_into("<Q", leaf, 8 + 8 * j, k)
        leaf[0x60 + 12 * j:0x6C + 12 * j] = v
    struct.pack_into("<H", leaf, 0xE6, len(items))
    mem.put_bytes(SBUF, bytes(leaf))
    for i, v in enumerate((I64_MIN, SBUF if items else 0, 0, len(items))):
        w(at + 8 * i, 8, v)


def walk(mem, node, height, n_off, val, edges):
    """In-order rows of a B-tree node: keys at +8, length (u16) at n_off, val(node, j)."""
    n = mem.read(node + n_off, 2)
    if n > 11:
        raise X.Halt("node length %d" % n)
    rows = []
    for j in range(n + 1):
        if height:
            rows += walk(mem, mem.read(node + edges + 8 * j, 8), height - 1, n_off, val, edges)
        if j < n:
            rows.append((mem.read(node + 8 + 8 * j, 8), val(node, j)))
    return rows


def read_map(mem, at, stride, val_deque, n_off, val_tree, edges):
    tag, buf, head, length = (mem.read(at + 8 * i, 8) for i in range(4))
    if tag != I64_MIN:
        if length > tag or (tag and head >= tag):
            raise X.Halt("malformed deque at %#x" % at)
        rows = []
        for j in range(length):
            row = buf + stride * ((head + j) % tag)
            rows.append((mem.read(row, 8), val_deque(row)))
        return "deque", rows
    if buf == 0:
        return "tree0", []
    rows = walk(mem, buf, head, n_off, val_tree, edges)
    if len(rows) != length:
        raise X.Halt("tree length %d, walked %d" % (length, len(rows)))
    if [k for k, _ in rows] != sorted({k for k, _ in rows}):
        raise X.Halt("tree keys out of order")
    return "tree%d" % head, rows


def read_quote(mem):
    return read_map(mem, META + 0x2E8, 16, lambda r: mem.read(r + 8, 1), 0x62,
                    lambda n, j: mem.read(n + 0x64 + j, 1), 0x70)


def read_samples(mem):
    return read_map(mem, META + 0x2C8, 24, lambda r: mem.bytes_at(r + 8, 12).hex(), 0xE6,
                    lambda n, j: mem.bytes_at(n + 0x60 + 12 * j, 12).hex(), 0xE8)


def put_state(m, state, st):
    q, qform, s, sform = st
    mem = m.memory
    mem.reset(0x110000)
    state["bump"] = BUMP
    for i, (base, quote) in enumerate(PAIR_ROWS):
        mem.put_bytes(PAIRS + 32 * i, struct.pack("<QQQQ", base, quote, 0, 0))
    for i, (_, wei, linked, fee) in enumerate(TOKENS):
        row = ROWS + ROW * i
        mem.put_bytes(row, bytes(ROW))
        mem.write(row + 0x48, 1, wei)
        mem.write(row + 0x49, 1, wei)
        for j, p in enumerate(linked):
            mem.write(LINKED + 0x100 * i + 8 * j, 8, p)
        mem.write(row + 0x58, 8, LINKED + 0x100 * i)
        mem.write(row + 0x60, 8, len(linked))
        mem.write(row + 0x118, 8, fee)
    mem.write(META + 0x8, 8, PAIRS)
    mem.write(META + 0x10, 8, len(PAIR_ROWS))
    mem.write(META + 0x20, 8, ROWS)
    mem.write(META + 0x28, 8, len(TOKENS))
    put_quote(mem, META + 0x2E8, QUOTE_STATES[q], qform)
    put_samples(mem, META + 0x2C8, SAMPLE_STATES[s], sform)


def sample_for(index):
    return hashlib.sha256(b"sample %d" % index).digest()[:12]


def run_case(m, state, st, op, index):
    kind, token, override = op
    put_state(m, state, st)
    mem = m.memory
    mem.put_bytes(OUT, b"\xa5" * 0x80)
    sample = sample_for(index)
    try:
        if kind == "enable":
            mem.put_bytes(SAMPLE, sample)
            m.run(ENABLE, {X.RDI: OUT, X.RSI: META, X.RDX: token, X.RCX: SAMPLE, X.R8: override})
        else:
            m.run(DISABLE, {X.RDI: OUT, X.RSI: EXCH, X.RDX: token})
    except X.Panicked as exc:
        return ("panic:" + str(exc), "-", "-", "-", "-", sample.hex())
    except Stop as stop:
        outcome = "stop:pairs=" + ",".join(map(str, stop.pairs))
    else:
        tag = mem.read(OUT, 2)
        if tag == 0xEE:
            text = mem.bytes_at(mem.read(OUT + 8, 8), mem.read(OUT + 0x10, 8)).decode()
            outcome = "0xee:" + text
        else:
            outcome = "%#x" % tag
    qform, qrows = read_quote(mem)
    sform, srows = read_samples(mem)
    return (outcome, qform, ",".join("%d=%d" % r for r in qrows) or "-",
            sform, ",".join("%d=%s" % r for r in srows) or "-", sample.hex())


HEADER = ["case", "quote_state", "quote_form", "sample_state", "sample_form", "op", "token", "override",
          "outcome", "quote_form_after", "quote_after", "sample_form_after", "samples_after", "sample_in"]


def table(patches=None):
    _, m, state = setup(patches)
    rows = []
    index = 0
    for st in states():
        for op in OPS:
            got = run_case(m, state, st, op, index)
            rows.append([str(index), *st, op[0], str(op[1]), str(op[2]), *got])
            index += 1
    return rows


def render(rows):
    return "\n".join("\t".join(r) for r in [HEADER] + rows) + "\n"


def state_table():
    lines = ["token\tname\twei_decimals\tlinked_pairs\tdeployer_fee_share"]
    for i, (name, wei, linked, fee) in enumerate(TOKENS):
        lines.append("%d\t%s\t%d\t%s\t%d" % (i, name, wei, ",".join(map(str, linked)) or "-", fee))
    lines.append("")
    lines.append("pair\tbase\tquote")
    for i, (b, q) in enumerate(PAIR_ROWS):
        lines.append("%d\t%d\t%d" % (i, b, q))
    lines.append("")
    lines.append("quote_state\trows")
    for k, v in QUOTE_STATES.items():
        lines.append("%s\t%s" % (k, ",".join("%d=%d" % r for r in v) or "-"))
    lines.append("")
    lines.append("sample_state\trows")
    for k, v in SAMPLE_STATES.items():
        lines.append("%s\t%s" % (k, ",".join("%d=%s" % (a, b.hex()) for a, b in v) or "-"))
    return "\n".join(lines) + "\n"


def summary(rows):
    out = {}
    for r in rows:
        key = r[5] + " " + (r[8].split(":")[0] if not r[8].startswith("0xee") else r[8])
        out[key] = out.get(key, 0) + 1
    return {"cases": len(rows), "outcomes": dict(sorted(out.items())),
            "forms_after": sorted({r[9] for r in rows} | {r[11] for r in rows})}


# byte patches of the target; each must change cases.tsv or halt
MUTATIONS = [
    ("wei decimals compared with 7", {0x3C497F6: 0x07}),
    ("linked pair quote compared with 1, not USDC", {0x3C4984F: 0x01}),
    ("deployer fee share compared with 1", {0x3C4985A: 0x01}),
    ("override ignored (jne -> je)", {0x3C4996B: 0x74}),
    ("status test inverted (je -> jne)", {0x3C49970: 0x75}),
    ("enable writes status 1 (xor edx,edx -> mov dl,1)", {0x3C499A8: 0xB2, 0x3C499A9: 0x01}),
    ("disable token 0 test inverted (je -> jne)", {0x2C5356D: 0x85}),
    ("disable compares status with 0", {0x2C53661: 0x00}),
    ("disable writes status 2", {0x2C5367B: 0x02}),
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
