#!/usr/bin/env python3
"""RE-004 #3908: a spotSend whose new-account fee is paid, run from node #115 bytes.

The settle packet (RE-004-i3908-spot-send-settle) runs spotSend's body 0x2bfd360 to its
return, but its quote_token_to_status (+0x378 of the exchange, +0x2e8 of SpotMeta) is
always empty, so every fee ends in 0x105. Here the same machine is given that map, in
both forms #115 reads (a VecDeque<(u64, u8)> of 16-byte rows, or a BTreeMap<u64, u8>
behind the i64::MIN tag: keys +8, length +0x62, values +0x64), the token rows' sz
decimals (+0x48 of the 0x158-byte row, read by 0x3c49360 and 0x4217e60), and the spot
clearinghouse's token_fees_collected (+0x530 of the clearinghouse at +0x80, i.e. +0x5b0
of the exchange; the same deque/B-tree hybrid with 16-byte (token, units) rows, tree
values at leaf +0x60). The body then runs from #115 bytes through 0x2bfc4e0 (which
token pays), 0x2bfbe20 (taking the fee: hold 0x3bf4b00, debit 0x3bfa910, accrual
0x2a8a8e0, token_fees_collected 0x2dbaf90/0x24247b0, the record marks, 0x2c01570) and
the transfer itself.

Read back after each run: the outcome tag; for 0x105 the text and the (token, units)
rows 0x2bfc4e0 returns; every balance row of the sender and the receiver; both records
(+0x10 value and +0x3e mark); token_fees_collected.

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
    "spot_send_settle_emulate", HERE.parent / "RE-004-i3908-spot-send-settle" / "emulate.py")
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)
B, R2 = S.B, S.R2
EXCH = S.EXCH
I64_MIN = B.I64_MIN

PAY, PAY_END = 0x2BFC4E0, 0x2BFCECD      # which token pays the fee
TAKE, TAKE_END = 0x2BFBE20, 0x2BFC4D2    # takes it
SCALE, SCALE_END = 0x3C49360, 0x3C49433  # 10^(wei of token 0 - sz of the token), slot 0x64e7168
TO_UNITS, TO_UNITS_END = 0x4217E60, 0x4217F8B
FEES_ENTRY, FEES_ENTRY_END = 0x2DBAF90, 0x2DBB373

QTS = X.HEAP_BASE + 0x2B0000
FEES = X.HEAP_BASE + 0x2B1000

# token_fees_collected is read here; it is no longer a zero field
B.FIELDS.update({
    0x5B0: (8, "token_fees_collected tag / deque capacity (clearinghouse +0x530)"),
    0x5B8: (8, "token_fees_collected buffer / root"), 0x5C0: (8, "token_fees_collected head / height"),
    0x5C8: (8, "token_fees_collected length"),
})

# sz decimals of the sibling's ten token rows (wei decimals 8, 5, 2, 8, 0, 18, 6, 3, 1, 4)
SZ = [8, 0, 0, 2, 0, 5, 1, 3, 1, 2]


def put_map(mem, at, items, form, value_size):
    """The deque/B-tree hybrid at `at`: (tag or capacity, buffer or root, head or height, length)."""
    w = mem.write
    base = QTS if value_size == 1 else FEES
    if form == "deque":
        for j, (k, v) in enumerate(items):
            mem.put_bytes(base + 16 * j, struct.pack("<QQ", k, v))
        for i, v in enumerate((len(items), base if items else 8, 0, len(items))):
            w(at + 8 * i, 8, v)
        return
    leaf = bytearray(b"\x5a" * 0xC0)
    struct.pack_into("<Q", leaf, 0, 0)
    for j, (k, v) in enumerate(items):
        struct.pack_into("<Q", leaf, 8 + 8 * j, k)
        if value_size == 1:
            leaf[0x64 + j] = v
        else:
            struct.pack_into("<Q", leaf, 0x60 + 8 * j, v)
    struct.pack_into("<H", leaf, 0x62 if value_size == 1 else 0xBA, len(items))
    mem.put_bytes(base, bytes(leaf))
    for i, v in enumerate((I64_MIN, base, 0, len(items))):
        w(at + 8 * i, 8, v)


_settle_put = B.put_state


def put_state(body, st):
    _settle_put(body, st)
    mem = body.m.memory
    for i, sz in enumerate(st.get("sz", SZ)[:len(R2.CONFIGS[st.get("cfg", "plain")][0])]):
        mem.write(R2.ROWS + R2.ROW * i + 0x48, 1, sz)
    put_map(mem, EXCH + 0x378, sorted(st.get("qts", {}).items()), st.get("qform", "tree"), 1)
    put_map(mem, EXCH + 0x5B0, sorted(st.get("fees", {}).items()), st.get("fform", "deque"), 8)


B.put_state = put_state


def read_map(mem, at, value_size):
    tag, buf, head, length = (mem.read(at + 8 * i, 8) for i in range(4))
    if tag != I64_MIN:
        if length > tag or (tag and head >= tag):
            raise X.Halt("malformed deque at %#x" % at)
        rows = [struct.unpack("<QQ", mem.bytes_at(buf + 16 * ((head + j) % tag), 16)) for j in range(length)]
        return [(k, v & (0xFF if value_size == 1 else (1 << 64) - 1)) for k, v in rows]
    if buf == 0:
        return []
    if head:
        raise X.Halt("map deeper than one leaf")
    n = mem.read(buf + (0x62 if value_size == 1 else 0xBA), 2)
    return [(mem.read(buf + 8 + 8 * j, 8),
             mem.read(buf + 0x64 + j, 1) if value_size == 1 else mem.read(buf + 0x60 + 8 * j, 8)) for j in range(n)]


def record(mem, user):
    """(value at record +0x10, mark at record +0x3e) of one user in +0x968, or None."""
    for i in range(mem.read(EXCH + 0x978, 8)):
        entry = mem.read(EXCH + 0x970, 8) + 0x60 * i
        if mem.bytes_at(entry + 0x48, 20) == user:
            v = mem.read(entry + 0x18, 8)
            return "%d/%d" % (v - (1 << 64) if v >> 63 else v, mem.read(entry + 0x46, 1))
    return "-"


def rows(mem_m, user):
    got = S.balances(mem_m, user)
    if got is None:
        return "absent"
    return ",".join("%d=%d:%d:%d" % ((t,) + v) for t, v in sorted(got.items())) or "-"


def run(body, st, name, amount, dest, sender=B.SENDER):
    try:
        result, after = S.run(body, st, name, amount, dest, sender)
    except X.Halt as exc:
        if not str(exc).startswith("the body did not return: panic:"):
            raise
        return str(exc).split(": ", 1)[1], None
    if after is None:
        return result, None
    m = body.m
    mem = m.memory
    passed = after.split("\t")[0]
    text, tried = "-", "-"
    if result == "tag:0x105":
        cap, ptr, length = (mem.read(R2.OUT + 8 + 8 * i, 8) for i in range(3))
        text = mem.bytes_at(ptr, length).decode() if length else ""
        vcap, vptr, vlen = (mem.read(R2.OUT + 0x20 + 8 * i, 8) for i in range(3))
        if vlen > vcap:
            raise X.Halt("malformed 0x105 vector")
        tried = ",".join("%d=%d" % struct.unpack("<QQ", mem.bytes_at(vptr + 16 * j, 16)) for j in range(vlen)) or "-"
    fees = ",".join("%d=%d" % kv for kv in read_map(mem, EXCH + 0x5B0, 8)) or "-"
    cols = (passed, text.encode().hex() or "-", tried, rows(m, sender), rows(m, dest),
            record(mem, sender), record(mem, dest), fees)
    return result, "\t".join(cols)


S_, K, N = B.S, B.K, B.N
C = B.addr(0x0C)
M = 2 ** 64 - 1
HYPE_NAME = "HYPE:" + R2.hexid(3)
USERS = B.BASE_USERS
USERS_HYPE = {S_: {0: (10 ** 9, 10 ** 8), 2: (500, 0), 3: (5 * 10 ** 8, 0), 5: (M, M - 1)}, K: {}}
USERS_POOR = {S_: {0: (10 ** 8, 0), 2: (150, 50)}, K: {}}
R = {S_: 0}

STATES = {
    "q_usdc": {"users": USERS, "records": R, "qts": {0: 0}},
    "q_usdc_deque": {"users": USERS, "records": R, "qts": {0: 0}, "qform": "deque"},
    "q_abc": {"users": USERS, "records": R, "qts": {2: 0}},
    "q_usdc_abc": {"users": USERS, "records": R, "qts": {0: 0, 2: 0}},
    "q_usdc_abc_deque": {"users": USERS, "records": R, "qts": {0: 0, 2: 0}, "qform": "deque"},
    "q_usdc_off_abc": {"users": USERS, "records": R, "qts": {0: 1, 2: 0}},
    "q_off": {"users": USERS, "records": R, "qts": {0: 1, 2: 1}},
    "q_purr": {"users": USERS, "records": R, "qts": {1: 0}},
    "q_hype": {"users": USERS_HYPE, "records": R, "qts": {3: 0}},
    "q_all": {"users": USERS_HYPE, "records": R, "qts": {0: 0, 1: 0, 2: 0, 3: 0}},
    "q_poor": {"users": USERS_POOR, "records": R, "qts": {0: 0, 2: 0}},
    "q_fees": {"users": USERS, "records": R, "qts": {0: 0, 2: 0}, "fees": {0: 7, 2: 3}},
    "q_fees_tree": {"users": USERS, "records": R, "qts": {0: 0, 2: 0}, "fees": {0: 7, 2: 3}, "fform": "tree"},
    "q_fees_max": {"users": USERS, "records": R, "qts": {0: 0, 2: 0}, "fees": {0: M - 5, 2: M}},
    "q_records_two": {"users": USERS, "records": {K: 1, S_: 0}, "qts": {0: 0}},
    "q_unpaid": {"users": USERS, "records": {S_: 1}, "qts": {0: 0}},
    "q_records_empty": {"users": USERS, "records": {}, "qts": {0: 0}},
    "q_abc_sz9": {"users": USERS, "records": R, "qts": {2: 0}, "sz": [8, 0, 9, 2, 0, 5, 1, 3, 1, 2]},
    "q_abc_sz2": {"users": USERS, "records": R, "qts": {2: 0}, "sz": [8, 0, 2, 2, 0, 5, 1, 3, 1, 2]},
}

SENDS = [("USDC", "0"), ("USDC", "1"), ("USDC", "8"), ("USDC", "8.00000001"), ("USDC", "9"),
         (B.ABC_NAME, "0"), (B.ABC_NAME, "4"), (B.ABC_NAME, "5"), ("PURR", "0"), (HYPE_NAME, "1")]
DESTS = [N, K, C]


def cases():
    for state in STATES:
        for token, amount in SENDS:
            for dest in DESTS:
                yield state, token, amount, dest


def state_rows():
    def kv(d):
        return ",".join("%d=%d" % x for x in sorted(d.items())) or "-"

    out = ["state\tusers\trecords\tquote_token_to_status\tqform\ttoken_fees_collected\tfform\tsz"]
    for name, st in STATES.items():
        users = ";".join("%s=%s" % (a.hex(), ",".join("%d:%d:%d" % (t, *v) for t, v in sorted(b.items())))
                         for a, b in st["users"].items()) or "-"
        records = ",".join("%s=%d" % (a.hex(), f) for a, f in st["records"].items()) or "-"
        out.append("\t".join((name, users, records, kv(st.get("qts", {})), st.get("qform", "tree"),
                              kv(st.get("fees", {})), st.get("fform", "deque"),
                              ",".join(map(str, st.get("sz", SZ))))))
    return "\n".join(out) + "\n"


PANIC_CONST = 0x1681E40   # GOT 0x64df848: core::panicking::panic_const_* (overflow messages)


def make_body(image, patches=None):
    """The settle packet's machine; the overflow panic entry raises like the sibling's others."""
    if image.relative()[0x64DF848] != PANIC_CONST:
        raise X.EvidenceError("GOT 0x64df848 no longer names 0x1681e40")
    body = S.make_body(image, patches)

    def panic_const(mm):
        raise R2.Panic("overflow@%s" % R2.loc(image, mm.regs[X.RDI]))

    body.m.calls[PANIC_CONST] = panic_const
    return body


def generate(image, patches=None):
    body = make_body(image, patches)
    out = ["state\ttoken_hex\tamount_hex\tdest_hex\tresult\tpassed\ttext_hex\ttried\tsender_rows\tdest_rows"
           "\tsender_record\tdest_record\tfees_collected"]
    mix = {}
    for state, token, amount, dest in cases():
        result, after = run(body, STATES[state], token, amount, dest)
        if after is None:
            after = "\t".join(["-"] * 8)
        key = result.split("@")[0]
        mix[key] = mix.get(key, 0) + 1
        out.append("\t".join((state, token.encode().hex(), amount.encode().hex(), dest.hex(), result, after)))
    return {"states.tsv": state_rows(), "cases.tsv": "\n".join(out) + "\n"}, {"rows": len(out) - 1, **mix}


# (name, va, old byte, new byte); each must change cases.tsv or halt
CONTROLS = [
    ("pay_status_0_cmp_to_1", 0x2BFC618 + 2, 0x00, 0x01),       # cmp byte [rsi],0 (sent token pays alone)
    ("pay_fee_x100_to_x101", 0x2BFC90E + 3, 0x64, 0x65),        # imul rcx,r13,0x64
    ("pay_kind1_tag_1_to_2", 0x2BFCD50 + 4, 0x01, 0x02),        # mov byte [r14+8],1
    ("take_fees_add_to_sub", 0x2BFC177 + 1, 0x01, 0x29),        # add rcx,r15 (token_fees_collected)
    ("take_ntl_scale_shift", 0x2BFC0EA + 3, 0x02, 0x03),        # shr r13,2 (/100 of the USDC fee)
    ("take_mark_sender_0_to_1", 0x2BFC27F + 3, 0x00, 0x01),     # mov byte [rax+0x3e],0
    ("scale_token_sz_48_to_49", 0x3C49386 + 3, 0x48, 0x49),     # sub cl,[rax+rdx+0x48] (sz)
]


def main(argv=None):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--verify", action="store_true")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    image, blob = B.load()
    for start, end in ((PAY, PAY_END), (TAKE, TAKE_END), (SCALE, SCALE_END), (TO_UNITS, TO_UNITS_END),
                       (FEES_ENTRY, FEES_ENTRY_END)):
        if image.fde(start) != (start, end):
            raise SystemExit("FDE of %#x is not [%#x, %#x)" % (start, start, end))
    if image.relative()[0x64E7168] != SCALE:
        raise SystemExit("GOT 0x64e7168 no longer names 0x3c49360")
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
    print("%d spotSend rows with quote tokens re-derived from #115 bytes" % stats["rows"])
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
            print("control %-28s %s" % (name, "rejected" if changed else "NOT DETECTED"))
        print("%d/%d byte-patch controls rejected" % (rejected, len(CONTROLS)))
        if rejected != len(CONTROLS):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
