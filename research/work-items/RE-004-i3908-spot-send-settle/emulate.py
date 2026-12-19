#!/usr/bin/env python3
"""RE-004 #3908: spotSend's body 0x2bfd360 run from node #115 bytes to its return.

The sibling packet RE-004-i3908-spot-send-body-checks stops 0x2bfd360 at 0x2bfdc01, the
first instruction after the balance check 0x3bf4fa0 passed. Here the same machine runs
on: the fee payment 0x2bfc4e0, 0x2bfbe20, the hold 0x3bf4b00, the debit 0x3bfa910, the
record update 0x2a8a8e0, the credit 0x2c01920 (0x3bfa910, the holder note 0x3c003c0,
0x2a8a8e0, 0x2c01570), the event 0x2bfced0 and the tail of 0x2c00460. Afterwards the
spot balance rows of the sender and the receiver, and the per-user records (+0x968), are
read back from emulated memory as #115 left them.

The machine is the sibling's (only libc, the allocator and the scaler 0x421e9d0 are
served by Python). Two changes to its state, both here only:

- The two IndexMaps keyed by address (+0x3f0 spot users, +0x968 records) always get a
  hashbrown table (8 buckets, growth_left = 7 - items, items, entries capacity 16):
  past the balance check #115 probes them with one entry too (0x26fe6d0 from
  0x2a8a8e0), and inserts into them.
- A user's balance B-tree carries its length at entry +0x18 (0x3bfa910 increments it
  when it adds a row); the sibling left it as filler because nothing before
  0x2bfdc01 reads it.

Exchange fields the run reads after the balance check and that are zero in every state
are listed in FIELDS_ZERO; a read outside FIELDS and FIELDS_ZERO halts the run.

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
    "spot_send_body_checks_emulate", HERE.parent / "RE-004-i3908-spot-send-body-checks" / "emulate.py")
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)
R2 = B.R2

EXCH = B.EXCH
AFTER_HOLD = B.AFTER_HOLD
B.AFTER_HOLD = None            # the sibling's stop never fires: the body runs to its return
OK_TAG = 0x1A2

# Read after the balance check, zero in every state of this corpus. Names are not claimed.
FIELDS_ZERO = {
    0x0: (4, "tag compared with 1 at 0x2bfe87e (event branch)"),
    0x50: (8, "read at 0x2bfea5f when +0x78 is set"),
    0x60: (8, "copied into the event at 0x2bfe871"), 0x68: (4, "copied into the event at 0x2bfe865"),
    0x78: (1, "flag at 0x2bfea57"),
    0x378: (8, "quote_token_to_status tag/capacity (RE-010-i11358-spot-send-fee)"),
    0x380: (8, "quote_token_to_status"), 0x388: (8, "quote_token_to_status"),
    0x390: (8, "quote_token_to_status"),
    0x5d0: (8, "read by 0x2dcbc10 from 0x2c01570"), 0x5d8: (8, "read by 0x24c55a0"),
    0x5e0: (8, "read by 0x24c55a0"), 0x5e8: (8, "read by 0x24c55a0"),
    0x610: (8, "holder note map of 0x3c003c0 (RE-007-node115-part-risk-25-proof)"),
    0x618: (8, "holder note map"), 0x620: (8, "holder note map"), 0x628: (8, "holder note map"),
    0x968: (8, "records entries capacity"), 0x990: (8, "records growth_left"),
    0x998: (8, "records items"),
    0x3f0: (8, "users entries capacity"), 0x418: (8, "users growth_left"), 0x420: (8, "users items"),
    0xb9a: (1, "byte compared with 3 at 0x2bfdc55"),
    0x98: (8, "spot pairs pointer (32-byte rows), read by the price lookup 0x3bf61d0 at 0x3bf63b3"),
    0xa0: (8, "spot pairs length, 0x3bf63b7"),
    0x660: (8, "set probed for a user new to the spot map, 0x3bfac61 in 0x3bfa910"),
    0x4138: (8, "map of the token-row-0 address path, 0x2db05e0 (tag)"),
    0x4140: (8, "same map, 0x24c6676"), 0x4150: (8, "same map, 0x24c65eb"),
    0x42ad: (1, "byte compared with 1 at 0x2bfe3e7 on the path to the token's system address"),
}
FIELDS = dict(B.FIELDS)
FIELDS.update(FIELDS_ZERO)
FIELDS[0x3F8] = (16, "users entries pointer and length, read as one 16-byte copy")
FIELDS[0x970] = (16, "records entries pointer and length, read as one 16-byte copy")
B.FIELDS.clear()
B.FIELDS.update(FIELDS)

TABLES = (  # (state key, exchange offset of the IndexMap, hash fn, seeds, table area, entries)
    ("users", 0x3F0, B.SPOT_HASH, B.SEEDS_USERS, B.USERS_TABLE),
    ("records", 0x968, B.RECORD_HASH, B.SEEDS_RECORDS, B.RECORDS_TABLE),
)


DEQUES = X.HEAP_BASE + 0x2A0000


def rows_of(st, user):
    """Sorted (token, (total, hold, third)) rows of one user; the third value defaults to 0."""
    return [(t, tuple(v) + (0,) * (3 - len(v))) for t, v in sorted(st["users"][user].items())]


def put_state(body, st):
    plain = dict(st, users={a: {t: v[:2] for t, v in rows.items()} for a, rows in st.get("users", {}).items()})
    B_put_state(body, plain)
    w = body.m.memory.write
    for key, off, fn, seeds, table in TABLES:
        keys = list(st.get(key, {}))
        ctrl, mask = B.build_table(body, fn, seeds, keys, table)
        w(EXCH + off, 8, 16)                    # entries capacity
        w(EXCH + off + 0x18, 8, ctrl)
        w(EXCH + off + 0x20, 8, mask)
        w(EXCH + off + 0x28, 8, mask - len(keys))  # growth_left: 7 of 8 buckets
        w(EXCH + off + 0x30, 8, len(keys))
    mem = body.m.memory
    for i in range(len(R2.CONFIGS[st.get("cfg", "plain")][0])):
        w(R2.ROWS + R2.ROW * i + 0x58, 8, 8)    # the token's spot pairs: empty, so no price
        w(R2.ROWS + R2.ROW * i + 0x60, 8, 0)
    for i, a in enumerate(st.get("users", {})):
        entry = B.USERS_ENTRIES + 0x70 * i
        rows = rows_of(st, a)
        if st.get("form") == "deque":
            # VecDeque<(u64, (total, hold, third))>: capacity, buffer, head, length; 32-byte rows
            buf = DEQUES + 0x200 * i
            for j, (token, value) in enumerate(rows):
                mem.put_bytes(buf + 0x20 * j, struct.pack("<QQQQ", token, *value))
            for k, v in enumerate((len(rows), buf if rows else 8, 0, len(rows))):
                w(entry + 8 * k, 8, v)
            continue
        w(entry + 0x18, 8, len(rows))       # B-tree length
        root = mem.read(entry + 8, 8)
        if root:
            w(root, 8, 0)                   # the root leaf has no parent
            for j, (_token, value) in enumerate(rows):
                w(root + 0x60 + 0x18 * j + 0x10, 8, value[2])


B_put_state = B.put_state
B.put_state = put_state


def balances(m, user):
    """{token: (total, hold, third)} of one user in the IndexMap at +0x3f0, or None."""
    mem = m.memory
    for i in range(mem.read(EXCH + 0x400, 8)):
        entry = mem.read(EXCH + 0x3F8, 8) + 0x70 * i
        if mem.bytes_at(entry + 0x58, 20) != user:
            continue
        if mem.read(entry, 8) != B.I64_MIN:
            cap, buf, head, length = (mem.read(entry + 8 * k, 8) for k in range(4))
            if length > cap or (cap and head >= cap):
                raise X.Halt("malformed deque of %s" % user.hex())
            rows = [struct.unpack("<QQQQ", mem.bytes_at(buf + 0x20 * ((head + j) % cap), 0x20)) for j in range(length)]
            if [r[0] for r in rows] != sorted({r[0] for r in rows}):
                raise X.Halt("deque of %s is not sorted by token" % user.hex())
            return {r[0]: r[1:] for r in rows}
        root, height, length = (mem.read(entry + o, 8) for o in (8, 0x10, 0x18))
        if root == 0:
            if length:
                raise X.Halt("empty root with length %d" % length)
            return {}
        if height:
            raise X.Halt("balance B-tree deeper than one leaf")
        n = mem.read(root + 0x16A, 2)
        if n != length:
            raise X.Halt("leaf holds %d rows, length says %d" % (n, length))
        return {mem.read(root + 8 + 8 * j, 8): tuple(mem.read(root + 0x60 + 0x18 * j + 8 * k, 8) for k in range(3))
                for j in range(n)}
    return None


def record(m, user):
    """The i64 at record +0x10 (entry +0x18) of one user in +0x968, or None."""
    mem = m.memory
    for i in range(mem.read(EXCH + 0x978, 8)):
        entry = mem.read(EXCH + 0x970, 8) + 0x60 * i
        if mem.bytes_at(entry + 0x48, 20) == user:
            v = mem.read(entry + 0x18, 8)
            return v - (1 << 64) if v >> 63 else v
    return None


def fmt_rows(rows, token):
    if rows is None:
        return "absent"
    if token not in rows:
        return "-"
    return "%d:%d:%d" % rows[token]


def run(body, st, name, amount, dest, sender=B.SENDER):
    m = body.m
    seen = {}
    plain = m.step

    def step(row):
        if row.va == AFTER_HOLD:
            sp = m.regs[X.RSP]
            seen["req"] = (m.memory.read(sp + 0x20, 8), m.memory.read(sp + 0x28, 8))
            seen["fee"] = m.memory.read(sp + 0x138, 8)
            seen["mode"] = m.memory.read(sp + 0x94, 1)
        return plain(row)

    m.step = step
    try:
        result = B.run(body, st, name, amount, dest, sender)
    finally:
        m.step = plain
    if not result.startswith("tag:"):
        raise X.Halt("the body did not return: %s" % result)
    if "req" not in seen:
        return result, None
    token, units = seen["req"]
    passed = "token=%d:units=%d:fee=%d:mode=%d" % (token, units, seen["fee"] if seen["mode"] != 1 else 0, seen["mode"])
    after = "\t".join((fmt_rows(balances(m, sender), token), fmt_rows(balances(m, dest), token),
                       str(record(m, sender)), str(record(m, dest))))
    return result, passed + "\t" + after


S, K, N = B.S, B.K, B.N
NTL_USERS = {S: {0: (10 ** 9, 10 ** 8, 3_000), 2: (500, 0, 1_000), 5: (B.M, B.M - 1, 9)}, K: {2: (7, 0, 5)}}
STATES = dict(B.STATES)
STATES.update({
    # the third balance value (entry_ntl) not zero
    "ntl": {"users": NTL_USERS, "records": {S: 0}},
    # balances as VecDeque rows instead of B-trees (the form #115 writes below 32 rows)
    "deque": {"users": B.BASE_USERS, "records": {S: 0}, "form": "deque"},
    "ntl_deque": {"users": NTL_USERS, "records": {S: 0}, "form": "deque"},
    "three_users_deque": {"users": B.STATES["three_users"]["users"], "records": {S: 0}, "form": "deque"},
})


def cases():
    for token in B.TOKENS:
        for amount in B.AMOUNTS:
            for dest in B.DESTS:
                yield "base", token, amount, dest, S
    for state in STATES:
        if state == "base":
            continue
        for token, amount in B.FOCUS:
            for dest in B.FOCUS_DESTS:
                yield state, token, amount, dest, S
    for sender in (B.prefixed(0x30, 7), B.prefixed(0x32, 99_998), B.prefixed(0x20, 9), B.prefixed(0x20, 0)):
        for dest in (N, K):
            yield "base", "USDC", "0", dest, sender


def state_rows():
    def addrs(xs):
        return ",".join(sorted(a.hex() for a in xs)) or "-"

    rows = ["state\tusers\trecords\tvaults\tnative\tform\tnot_stored"]
    for name, st in STATES.items():
        users = ";".join("%s=%s" % (a.hex(), ",".join("%d:%d:%d:%d" % ((t,) + v) for t, v in rows_of(st, a)))
                         for a in st.get("users", {})) or "-"
        records = ",".join("%s=%d" % (a.hex(), f) for a, f in st.get("records", {}).items()) or "-"
        native = "-" if st.get("native") is None else str(st["native"])
        extra = ",".join(k for k in B.NOT_STORED if st.get(k)) or "-"
        rows.append("\t".join((name, users, records, addrs(st.get("vaults", ())), native,
                                st.get("form", "tree"), extra)))
    return "\n".join(rows) + "\n"


GOT_REALLOC, REALLOC = 0x64DF588, 0x635A7A0   # jemalloc realloc, reached from RawVec grow 0x43bd550


def make_body(image, patches=None):
    """The sibling's machine plus realloc: malloc from the same arena, then a copy of the new
    size (bytes past the old size are unspecified after realloc in jemalloc too)."""
    if image.relative()[GOT_REALLOC] != REALLOC:
        raise X.EvidenceError("GOT 0x64df588 no longer names realloc 0x635a7a0")
    body = B.Body(image, patches)
    m = body.m

    def realloc(mm):
        old, size = mm.regs[X.RDI], mm.regs[X.RSI]
        mm.regs[X.RDI] = size
        mm.arena.malloc(mm)
        if old:
            mm.memory.put_bytes(mm.regs[X.RAX], mm.memory.bytes_at(old, size))

    m.calls[REALLOC] = realloc
    return body


def generate(image, patches=None):
    body = make_body(image, patches)
    rows = ["state\tsender_hex\ttoken_hex\tamount_hex\tdest_hex\tresult\tpassed\tsender_row\tdest_row"
            "\tsender_record\tdest_record"]
    mix = {}
    for state, token, amount, dest, sender in cases():
        result, after = run(body, STATES[state], token, amount, dest, sender)
        if after is None:
            continue                     # refused before 0x2bfdc01: the sibling packet's rows
        key = result + (":fee" if ":fee=0:" not in after.split("\t")[0] else "")
        mix[key] = mix.get(key, 0) + 1
        rows.append("\t".join((state, sender.hex(), token.encode().hex(), amount.encode().hex(), dest.hex(),
                               result, after)))
    return {"states.tsv": state_rows(), "cases.tsv": "\n".join(rows) + "\n"}, {"rows": len(rows) - 1, **mix}


# (name, va, old byte, new byte); each must change cases.tsv or halt
CONTROLS = [
    ("fee_zero_je_to_jne", 0x2BFC4FA + 1, 0x84, 0x85),        # 0x2bfc4e0: test rcx,rcx / je (no fee)
    ("fee_ok_tag_1a2_to_1a3", 0x2BFC5C5 + 4, 0xA2, 0xA3),     # 0x2bfc4e0: mov word [r14],0x1a2
    ("hold_store_disp_8_to_0x10", 0x3BF4BE1 + 3, 0x08, 0x10),  # 0x3bf4b00: mov [rcx+8],r13 (hold)
    ("body_debit_flag_1_to_0", 0x2BFE5EF + 1, 0x01, 0x00),    # 0x2bfd360: mov ecx,1 before 0x3bfa910
    ("accrue_shift_11_to_10", 0x2A8A9B9 + 3, 0x0B, 0x0A),     # 0x2a8a8e0: sar rdx,11 (/10,000)
]


def main(argv=None):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--verify", action="store_true")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    image, blob = B.load()
    for name, va, old, _new in CONTROLS:
        if blob[image.offset(va)] != old:
            raise SystemExit("control %s: byte at %#x is %#x, not %#x" % (name, va, blob[image.offset(va)], old))
    files, stats = generate(image)
    summary = json.dumps(stats, indent=1, sort_keys=True) + "\n"
    if a.write:
        for fname, text in files.items():
            (HERE / fname).write_text(text)
        (HERE / "summary.json").write_text(summary)
        print("wrote", stats)
        return 0
    for fname, text in files.items():
        if (HERE / fname).read_text() != text:
            raise SystemExit("%s differs from the #115 emulation" % fname)
    if (HERE / "summary.json").read_text() != summary:
        raise SystemExit("summary.json differs")
    print("%d rows past the balance check re-derived from #115 bytes" % stats["rows"])
    if a.self_test:
        rejected = 0
        for name, va, _old, new in CONTROLS:
            try:
                mutated, _ = generate(image, {va: new})
                changed = mutated["cases.tsv"] != files["cases.tsv"]
            except (X.Halt, X.EvidenceError) as exc:
                changed = True
                print("  halted: %s" % exc)
            rejected += changed
            print("control %-34s %s" % (name, "rejected" if changed else "NOT DETECTED"))
        print("%d/%d byte-patch controls rejected" % (rejected, len(CONTROLS)))
        if rejected != len(CONTROLS):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
