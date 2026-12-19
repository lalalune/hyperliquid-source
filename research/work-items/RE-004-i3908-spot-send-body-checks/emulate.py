#!/usr/bin/env python3
"""RE-004 #3908: spotSend's body 0x2bfd360 run from node #115 bytes up to its balance check.

The amount helper 0x2c00460 runs as in RE-004-i3908-spot-send-token-row, but the body it
calls, 0x2bfd360, is no longer a stand-in: it runs from the target's bytes with every
function it reaches (vault B-tree, 0x3c07600, 0x421a740, 0x3c49440, 0x4200d90, the fee
0x2bfad60 with 0x2a8a770 and the IndexMap probes 0x3ee69c0 / 0x26fe6d0, the EVM-address
checks 0x3bf4c30 and 0x3c00800, the balance check 0x3bf4fa0 with 0x4716cc0 and both
LazyLock defaults through Once::call 0x5c87d50). The run stops at 0x2bfdc01, the first
instruction after the balance check passed, and records the fee and its two flags from
the body's frame; every earlier exit is a tag the body writes before it returns.

The exchange state is built in emulated memory (zero outside the fields listed in
FIELDS; every read of the exchange is logged and must fall in a listed field). The two
IndexMaps keyed by address are built with the target's own hash functions (0x4717440,
0x2b6e540) run on the seeds stored in the map, so the probes find the entries where
#115 would. Only libc and the allocator are served by Python, plus the scaler
0x421e9d0 through the vetted evaluator, as in the sibling packets. The captured binary
is never executed.

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import hashlib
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
    "spot_send_token_row_emulate", HERE.parent / "RE-004-i3908-spot-send-token-row" / "emulate.py")
R2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R2)
R1 = R2.R1

SHA = R2.SHA
BODY, BODY_END = 0x2BFD360, 0x2C0045A
FEE, FEE_END = 0x2BFAD60, 0x2BFB071
HOLD, HOLD_END = 0x3BF4FA0, 0x3BF511A
AFTER_HOLD = 0x2BFDC01          # first instruction once 0x3bf4fa0 answered true
SPOT_HASH, RECORD_HASH = 0x4717440, 0x2B6E540
DATA_LAZIES = (0x64FD958, 0x64FD9B0)  # LazyLock defaults read by 0x3bf4fa0 and 0x2a8a770

EXCH, META = R2.EXCH, R2.META
H = X.HEAP_BASE
USERS_ENTRIES = H + 0x270000
USERS_TABLE = H + 0x272000
BAL_LEAVES = H + 0x274000
RECORDS_ENTRIES = H + 0x278000
RECORDS_TABLE = H + 0x27A000
VAULT_LEAF = H + 0x27C000
FREEZE_LEAF = H + 0x27E000
OUTCOME_LINK = H + 0x27F000
SENDER_IN, DEST_IN = R2.SENDER, R2.DEST
I64_MIN = 1 << 63

# exchange offset -> (size, meaning); a read outside these is an error
FIELDS = {
    0x80: (4, "Option<native token> tag"), 0x88: (8, "native token index"),
    0xb0: (8, "token rows pointer"), 0xb8: (8, "token rows length"),
    0xe0: (8, "token-to-outcome entries"), 0xe8: (8, "token-to-outcome length"),
    0x170: (8, "outcome entries"), 0x178: (8, "outcome length"),
    0x290: (8, "excluded-token set root"), 0x298: (8, "excluded-token set height"),
    0x2f8: (8, "token identifiers tag"),  # +0x268 of the metadata, read by the lookup
    0x300: (8, "token identifiers root"), 0x308: (8, "token identifiers height"),
    0x3f8: (8, "users entries"), 0x400: (8, "users length"),
    0x408: (8, "users ctrl"), 0x410: (8, "users bucket mask"),
    0x428: (8, "users hash seed 0"), 0x430: (8, "users hash seed 1"),
    0x7c8: (8, "perp dexes pointer"), 0x7d0: (8, "perp dexes length"),
    0x970: (8, "records entries"), 0x978: (8, "records length"),
    0x980: (8, "records ctrl"), 0x988: (8, "records bucket mask"),
    0x9a0: (8, "records hash seed 0"), 0x9a8: (8, "records hash seed 1"),
    0xa18: (8, "vaults tag"), 0xa20: (8, "vaults root"), 0xa28: (8, "vaults height"),
    0x37da: (1, "EVM transfers off"), 0x4268: (8, "EVM transfer limit"),
    0x42ac: (1, "spot sends off"),
}
# 0x2f8.. are the identifier map of the sibling packet's put_state (META + 0x268).


def addr(tag):
    """20-byte test addresses: tag 1 is the sender, others are receivers."""
    return bytes([tag]) * 20


SENDER = bytes(range(1, 21))      # what 0x2c00460 forwards from SENDER_IN
DEST_DEFAULT = bytes(range(0xA1, 0xB5))


def prefixed(prefix, index):
    return bytes([prefix]) + bytes(11) + index.to_bytes(8, "big")


class Stop(Exception):
    pass


class Body:
    def __init__(self, image, patches=None):
        mach = R2.Machine(image, patches)
        del mach.m.calls[R2.BODY]            # 0x2bfd360 now runs from #115 bytes
        self.mach, self.m, self.image = mach, mach.m, image
        m = self.m
        data = image.named[".data"]
        lo, size = data["address"], data["size"]
        pristine = bytearray(image.blob[image.offset(lo):image.offset(lo) + size])
        for slot, value in image.relative().items():
            if lo <= slot < lo + size:
                struct.pack_into("<Q", pristine, slot - lo, value)
        self.data_pristine = bytes(pristine)
        self.data = bytearray(pristine)
        for lazy in DATA_LAZIES:
            if not lo <= lazy < lo + size:
                raise X.EvidenceError("lazy default %#x not in .data" % lazy)
        locate = m.memory.locate

        def locate_data(a, count):
            if lo <= a and a + count <= lo + size:
                return self.data, a - lo
            return locate(a, count)

        m.memory.locate = locate_data
        self.reads = set()
        bytes_at = m.memory.bytes_at

        def logged(a, count):
            if EXCH <= a < EXCH + 0x4400:
                self.reads.add((a - EXCH, count))
            return bytes_at(a, count)

        m.memory.bytes_at = logged
        plain = m.step

        def step(row):
            if row.va == AFTER_HOLD:
                raise Stop()
            return plain(row)

        m.step = step

    def hash(self, fn, seeds, key):
        """Run the map's hash function from #115 bytes on a 20-byte key."""
        m = self.m
        scratch = H + 0x2F0000
        m.memory.put_bytes(scratch, key)
        saved = m.regs[:]
        value = m.run(fn, {X.RDI: seeds[0], X.RSI: seeds[1], X.RDX: scratch})
        m.regs = saved
        return value


def build_table(body, fn, seeds, keys, table_at):
    """hashbrown RawTable<usize> of 8 buckets for IndexMap indices, h2 = hash >> 57."""
    mem = body.m.memory
    buckets, width = 8, 16
    ctrl = bytearray(b"\xff" * (buckets + width))
    slots = [None] * buckets
    for index, key in enumerate(keys):
        h = body.hash(fn, seeds, key)
        pos = h & (buckets - 1)
        slot = next((pos + j) & (buckets - 1) for j in range(buckets) if slots[(pos + j) & (buckets - 1)] is None)
        slots[slot] = index
        ctrl[slot] = h >> 57
        ctrl[((slot - width) & (buckets - 1)) + width] = h >> 57
    ctrl_at = table_at + 8 * buckets
    for slot, index in enumerate(slots):
        mem.write(ctrl_at - 8 * (slot + 1), 8, index if index is not None else 0x5A5A5A5A5A5A5A5A)
    mem.put_bytes(ctrl_at, bytes(ctrl))
    return ctrl_at, buckets - 1


SEEDS_USERS = (0x0123456789ABCDEF, 0x0F1E2D3C4B5A6978)
SEEDS_RECORDS = (0x1357924680ACE0BD, 0x2468ACE013579BDF)


def put_state(body, st):
    """st: dict with users {addr: {token: (total, hold)}}, unpaid {addr}, vaults {addr},
    frozen {token: {addr}}, excluded {token}, native (index or None), switch, evm_off,
    evm_limit, cfg (the sibling packet's token configuration)."""
    m = body.m
    mem = m.memory
    R2.put_state(m, st.get("cfg", "plain"), st.get("switch", 0))
    body.data[:] = body.data_pristine
    w = mem.write
    # token rows: +0x10 freeze set None, +0x12c Option<Address> None unless given (row 0)
    for i in range(max(len(R2.CONFIGS[st.get("cfg", "plain")][0]), 1)):
        w(R2.ROWS + R2.ROW * i + 0x10, 4, 0)
        w(R2.ROWS + R2.ROW * i + 0x12C, 1, 0)
    if st.get("row0_address"):
        w(R2.ROWS + 0x12C, 1, 1)
        mem.put_bytes(R2.ROWS + 0x12D, st["row0_address"])
    native = st.get("native")
    w(EXCH + 0x80, 4, 0 if native is None else 1)
    w(EXCH + 0x88, 8, native or 0)
    # excluded tokens (META + 0x48 + 0x1b8), as in the sibling packet
    excluded = sorted(st.get("excluded", ()))
    if excluded:
        leaf = bytearray(0x68)
        for i, key in enumerate(excluded):
            struct.pack_into("<Q", leaf, 8 + 8 * i, key)
        struct.pack_into("<H", leaf, 0x62, len(excluded))
        mem.put_bytes(R2.EXCL_LEAF, bytes(leaf))
        w(EXCH + 0x290, 8, R2.EXCL_LEAF)
    # token -> outcome: IndexMap<u64, u64> at META + 0x48 + 0x8 (entries 24 B: key +8,
    # value +0x10); one entry at most (0x3c07600 compares it without hashing)
    linked = st.get("outcome_token")
    if linked:
        mem.put_bytes(OUTCOME_LINK, struct.pack("<QQQ", 0x5A5A5A5A5A5A5A5A, *linked))
        w(EXCH + 0xE0, 8, OUTCOME_LINK)
    w(EXCH + 0xE8, 8, 1 if linked else 0)
    # freeze sets: token row +0x10 Some, +0x18 root, +0x20 height; leaf keys +8 (20 B), len +0xe6
    at = FREEZE_LEAF
    for token, who in sorted(st.get("frozen", {}).items()):
        row = R2.ROWS + R2.ROW * token
        leaf = bytearray(0xE8)
        for i, a in enumerate(sorted(who)):
            leaf[8 + 20 * i:28 + 20 * i] = a
        struct.pack_into("<H", leaf, 0xE6, len(who))
        mem.put_bytes(at, bytes(leaf))
        w(row + 0x10, 4, 1)
        w(row + 0x18, 8, at)
        w(row + 0x20, 8, 0)
        at += 0x100
    # vaults: BTreeMap<Address, _> leaf, keys at +0x7f0, len +0x8ce
    vaults = sorted(st.get("vaults", ()))
    w(EXCH + 0xA18, 8, I64_MIN)
    w(EXCH + 0xA28, 8, 0)
    if vaults:
        leaf = bytearray(b"\x5a" * 0x8D0)
        for i, a in enumerate(vaults):
            leaf[0x7F0 + 20 * i:0x804 + 20 * i] = a
        struct.pack_into("<H", leaf, 0x8CE, len(vaults))
        mem.put_bytes(VAULT_LEAF, bytes(leaf))
        w(EXCH + 0xA20, 8, VAULT_LEAF)
    else:
        w(EXCH + 0xA20, 8, 0)
    # spot users: IndexMap<Address, balances>, entries 0x70 B (key +0x58, balances at +0:
    # i64::MIN tag, root +8, height +0x10); balance leaf keys u64 at +8, values 24 B at +0x60
    users = st.get("users", {})
    keys = list(users)
    for i, a in enumerate(keys):
        entry = USERS_ENTRIES + 0x70 * i
        mem.put_bytes(entry, b"\x5a" * 0x70)
        mem.put_bytes(entry + 0x58, a)
        rows = sorted(users[a].items())
        w(entry, 8, I64_MIN)
        w(entry + 0x10, 8, 0)
        if rows:
            leaf = bytearray(b"\x5a" * 0x170)
            for j, (token, (total, hold)) in enumerate(rows):
                struct.pack_into("<Q", leaf, 8 + 8 * j, token)
                struct.pack_into("<QQQ", leaf, 0x60 + 0x18 * j, total, hold, 0)
            struct.pack_into("<H", leaf, 0x16A, len(rows))
            mem.put_bytes(BAL_LEAVES + 0x200 * i, bytes(leaf))
            w(entry + 8, 8, BAL_LEAVES + 0x200 * i)
        else:
            w(entry + 8, 8, 0)
    w(EXCH + 0x3F8, 8, USERS_ENTRIES)
    w(EXCH + 0x400, 8, len(keys))
    w(EXCH + 0x428, 8, SEEDS_USERS[0])
    w(EXCH + 0x430, 8, SEEDS_USERS[1])
    if len(keys) > 1:
        ctrl, mask = build_table(body, SPOT_HASH, SEEDS_USERS, keys, USERS_TABLE)
        w(EXCH + 0x408, 8, ctrl)
        w(EXCH + 0x410, 8, mask)
    # per-user records: IndexMap<Address, record>, entries 0x60 B (key +0x48, record +8,
    # flag at record +0x3e)
    records = st.get("records", {})
    keys = list(records)
    for i, a in enumerate(keys):
        entry = RECORDS_ENTRIES + 0x60 * i
        mem.put_bytes(entry, bytes(0x60))
        mem.put_bytes(entry + 0x48, a)
        w(entry + 8 + 0x3E, 1, records[a])
    w(EXCH + 0x970, 8, RECORDS_ENTRIES)
    w(EXCH + 0x978, 8, len(keys))
    w(EXCH + 0x9A0, 8, SEEDS_RECORDS[0])
    w(EXCH + 0x9A8, 8, SEEDS_RECORDS[1])
    if len(keys) > 1:
        ctrl, mask = build_table(body, RECORD_HASH, SEEDS_RECORDS, keys, RECORDS_TABLE)
        w(EXCH + 0x980, 8, ctrl)
        w(EXCH + 0x988, 8, mask)
    w(EXCH + 0x7C8, 8, 8)
    w(EXCH + 0x7D0, 8, 0)
    w(EXCH + 0x37DA, 1, st.get("evm_off", 0))
    w(EXCH + 0x4268, 8, st.get("evm_limit", 0))


def run(body, st, name, amount, dest, sender=SENDER):
    """0x2c00460 -> 0x2bfd360 until it returns or passes the balance check."""
    mach, m = body.mach, body.m
    R2.reset(mach)
    body.reads = set()
    put_state(body, st)
    data, text = name.encode(), amount.encode()
    mem = m.memory
    mem.put_bytes(R2.NAME_IN, data or b"\0")
    mem.put_bytes(R2.AMOUNT_TEXT, text or b"\0")
    mem.put_bytes(R2.AMOUNT, struct.pack("<QQQ", len(text), R2.AMOUNT_TEXT, len(text)))
    mem.put_bytes(SENDER_IN, sender)
    mem.put_bytes(DEST_IN, dest)
    mem.put_bytes(R2.OUT, b"\xcc" * 0x70)
    try:
        m.run(R2.HELPER, {X.RDI: R2.OUT, X.RSI: EXCH, X.RDX: SENDER_IN, X.RCX: DEST_IN,
                          X.R8: R2.NAME_IN, X.R9: len(data)}, stack=(R2.AMOUNT, 1, R2.TIME))
    except R2.Panic as exc:
        return "panic:%s" % exc
    except Stop:
        sp = m.regs[X.RSP]
        fee = mem.read(sp + 0x138, 8)
        paid_flag = mem.read(sp + 0x40, 1) & 1
        mode = mem.read(sp + 0x94, 1)
        req = mem.read(sp + 0x20, 8), mem.read(sp + 0x28, 8)
        if mode == 1:  # to the token's system address: [rsp+0x138] holds address bytes, no fee
            return "pass:token=%d:units=%d:evm" % req
        return "pass:token=%d:units=%d:fee=%d:flag=%d:path=%d" % (req[0], req[1], fee, paid_flag, mode)
    finally:
        bad = sorted((o, c) for o, c in body.reads if not any(f <= o and o + c <= f + s for f, (s, _) in FIELDS.items()))
        if bad:
            raise X.Halt("exchange read outside the listed fields: %r" % bad[:5])
    return "tag:%#x" % mem.read(R2.OUT, 2)


# ---------------------------------------------------------------- corpus
S, K, N, V = SENDER, addr(0xB2), addr(0x09), addr(0x0A)
M = 2 ** 64 - 1
BASE_USERS = {S: {0: (10 ** 9, 10 ** 8), 2: (500, 0), 5: (M, M - 1)}, K: {}}

STATES = {
    "base": {"users": BASE_USERS, "records": {S: 0}},
    "records_empty": {"users": BASE_USERS, "records": {}},
    "unpaid": {"users": BASE_USERS, "records": {S: 1}},
    "records_two": {"users": BASE_USERS, "records": {K: 1, S: 0}},
    "records_two_unpaid": {"users": BASE_USERS, "records": {K: 0, S: 1}},
    "sender_only": {"users": {S: BASE_USERS[S]}, "records": {S: 0}},
    "no_users": {"users": {}, "records": {S: 0}},
    "three_users": {"users": {N: {}, S: BASE_USERS[S], K: {}}, "records": {S: 0}},
    "native_abc": {"users": BASE_USERS, "records": {S: 0}, "native": 2},
    "native_usdc": {"users": BASE_USERS, "records": {S: 0}, "native": 0},
    "vault": {"users": BASE_USERS, "records": {S: 0}, "vaults": {V, addr(0x0B)}},
    "frozen_sender": {"users": BASE_USERS, "records": {S: 0}, "frozen": {2: {S}}},
    "frozen_dest": {"users": BASE_USERS, "records": {S: 0}, "frozen": {2: {K, addr(0x0C)}}},
    "excluded": {"users": BASE_USERS, "records": {S: 0}, "excluded": {2}},
    "outcome_link": {"users": BASE_USERS, "records": {S: 0}, "outcome_token": (2, 7)},
    "excluded_usdc": {"users": BASE_USERS, "records": {S: 0}, "excluded": {0}},
    "outcome_link_usdc": {"users": BASE_USERS, "records": {S: 0}, "outcome_token": (0, 7)},
    "outcome_link_purr": {"users": BASE_USERS, "records": {S: 0}, "outcome_token": (1, 7), "cfg": "full"},
    "switch_off": {"users": BASE_USERS, "records": {S: 0}, "switch": 1},
    "row0_address": {"users": BASE_USERS, "records": {S: 0}, "row0_address": N},
    "row0_sender": {"users": BASE_USERS, "records": {S: 0}, "row0_address": S},
    "row0_sender_unpaid": {"users": BASE_USERS, "records": {S: 1}, "row0_address": S},
    "evm_limit": {"users": BASE_USERS, "records": {S: 0}, "evm_limit": 10 ** 9},
    "evm_limit_off": {"users": BASE_USERS, "records": {S: 0}, "evm_limit": 10 ** 9, "evm_off": 1},
}
# what hl-node stores: users, records (the sender's mark), vaults, native token
NOT_STORED = ("frozen", "excluded", "outcome_token", "switch", "row0_address", "evm_limit", "evm_off")

ABC_NAME = R2.HELPER_NAMES[3]
TOKENS = ["USDC", ABC_NAME, "PURR", "BIG:" + R2.hexid(5), "ZERO:" + R2.hexid(4)]
AMOUNTS = ["0", "1", "4.99", "5", "5.01", "9", "9.00000001", "0.00000001"]
DESTS = [K, N, S, b"\xff" * 20, b"\xfe" + b"\xff" * 19, b"\x22" * 20,
         prefixed(0x30, 0), prefixed(0x30, 999_999), prefixed(0x30, 1_000_000), prefixed(0x31, 5),
         prefixed(0x32, 99_998), prefixed(0x32, 99_999), prefixed(0x20, 0), prefixed(0x20, 2),
         prefixed(0x20, 99_998), prefixed(0x20, 99_999), prefixed(0x2F, 0)]
FOCUS = [("USDC", "9"), ("USDC", "9.00000001"), (ABC_NAME, "5"), (ABC_NAME, "5.01"), ("BIG:" + R2.hexid(5), "0"),
         ("PURR", "0")]
FOCUS_DESTS = [K, N, V, prefixed(0x20, 0), prefixed(0x20, 2), b"\x22" * 20, addr(0x0C)]


def cases():
    for token in TOKENS:
        for amount in AMOUNTS:
            for dest in DESTS:
                yield "base", token, amount, dest, S
    for state in STATES:
        if state == "base":
            continue
        for token, amount in FOCUS:
            for dest in FOCUS_DESTS:
                yield state, token, amount, dest, S
    # the fee's exemption for senders of families 1 to 3, and a sender of family 0
    for sender in (prefixed(0x30, 7), prefixed(0x32, 99_998), prefixed(0x20, 9), prefixed(0x20, 0)):
        st = "base"
        for dest in (N, K):
            yield st, "USDC", "0", dest, sender


def state_rows():
    def addrs(xs):
        return ",".join(sorted(a.hex() for a in xs)) or "-"

    rows = ["state\tusers\trecords\tvaults\tnative\tnot_stored"]
    for name, st in STATES.items():
        users = ";".join("%s=%s" % (a.hex(), ",".join("%d:%d:%d" % (t, tot, hold) for t, (tot, hold) in sorted(b.items())))
                         for a, b in st.get("users", {}).items()) or "-"
        records = ",".join("%s=%d" % (a.hex(), f) for a, f in st.get("records", {}).items()) or "-"
        native = "-" if st.get("native") is None else str(st["native"])
        extra = ",".join(k for k in NOT_STORED if st.get(k)) or "-"
        rows.append("\t".join((name, users, records, addrs(st.get("vaults", ())), native, extra)))
    return "\n".join(rows) + "\n"


def generate(image, patches=None):
    body = Body(image, patches)
    rows = ["state\tsender_hex\ttoken_hex\tamount_hex\tdest_hex\tresult"]
    mix = {}
    for state, token, amount, dest, sender in cases():
        r = run(body, STATES[state], token, amount, dest, sender)
        key = r.split(":")[0] if r.startswith("pass") else r.split("@")[0]
        mix[key] = mix.get(key, 0) + 1
        rows.append("\t".join((state, sender.hex(), token.encode().hex(), amount.encode().hex(), dest.hex(), r)))
    return {"states.tsv": state_rows(), "cases.tsv": "\n".join(rows) + "\n"}, {"rows": len(rows) - 1, **mix}


# Byte patches in 0x2bfd360, 0x2bfad60 and 0x3bf4fa0; each must change at least one row.
CONTROLS = [
    ("body_switch_je_to_jne", 0x2BFD4A4, 0x74, 0x75),          # cmp byte [rsi+0x42ac],0
    ("body_self_tag_ed_to_ee", 0x2BFD616 + 2, 0xED, 0xEE),      # mov bx,0xed
    ("body_vault_tag_1c_to_1d", 0x2BFD641 + 2, 0x1C, 0x1D),     # mov bx,0x1c
    ("body_kind_3_to_4", 0x2BFD68B + 7, 0x03, 0x04),            # cmp dword [rsp+0x300],3
    ("body_freeze_tag_16e", 0x2BFD8A7 + 2, 0x6E, 0x6F),         # mov bx,0x16e
    ("body_native_tag_1_to_2", 0x2BFD8C7 + 6, 0x01, 0x02),      # cmp dword [rdx+0x80],1
    ("body_system_prefix_20_to_21", 0x2BFD91D + 7, 0x20, 0x21),  # mov byte [rsp+0x220],0x20
    ("body_family_tag_15f", 0x2BFDA0B + 1, 0x5F, 0x60),         # mov edx,0x15f
    ("body_evm_tag_27", 0x2BFDB1D + 2, 0x27, 0x28),             # mov ax,0x27
    ("body_hold_tag_106", 0x2BFDD2C + 4, 0x06, 0x07),           # mov word [r14],0x106
    ("fee_sender_family_1_to_4", 0x2BFADD7 + 1, 0x01, 0x04),    # mov edi,1 (sender)
    ("fee_unpaid_je_to_jne", 0x2BFADD5, 0x74, 0x75),            # cmp byte [rax+0x3e],0
    ("fee_amount_1e6", 0x2BFAE16 + 1, 0x40, 0x41),              # mov eax,0xf4240
    ("fee_users_one_jne_to_je", 0x2BFAF22, 0x74, 0x75),         # cmp r12,1 / je
    ("hold_setbe_to_setb", 0x3BF50BC + 1, 0x96, 0x92),          # setbe al
    ("hold_key_seta_to_setb", 0x3BF502D + 2, 0x97, 0x92),       # cmp r14,[key]; seta
]


def load():
    image, blob = R2.load()
    for start, end in ((BODY, BODY_END), (FEE, FEE_END), (HOLD, HOLD_END)):
        if image.fde(start) != (start, end):
            raise SystemExit("FDE of %#x is not [%#x, %#x)" % (start, start, end))
    if image.relative()[0x64E64A0] != HOLD:
        raise SystemExit("GOT 0x64e64a0 no longer names 0x3bf4fa0")
    return image, blob


def main(argv=None):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--verify", action="store_true")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    image, blob = load()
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
    print("%d body rows re-derived from #115 bytes" % stats["rows"])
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
            print("control %-30s %s" % (name, "rejected" if changed else "NOT DETECTED"))
        print("%d/%d byte-patch controls rejected" % (rejected, len(CONTROLS)))
        if rejected != len(CONTROLS):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
