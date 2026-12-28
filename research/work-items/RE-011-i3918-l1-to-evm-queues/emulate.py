#!/usr/bin/env python3
"""RE-011 #3918: which rows a transfer to the EVM puts in the two L1-to-EVM queues, from node #115 bytes.

The spot-send packets of #3908 run the transfer body 0x2bfd360 but keep the EVM switch (+0x42ad) off. Here
the same machine gets the state of that path, and the body is called with a request of its own, so that the
`send_to_evm_data` of a `sendToEvmWithData` and the optional payer can be set too. Everything between the
request and the queues is the target's code. Python serves libc, the allocator and, additionally here, the
price of one spot pair (0x3c11570, which reads an order book).

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import itertools
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "spot_send_fee_paid_emulate", HERE.parent / "RE-004-i3908-spot-send-fee-paid" / "emulate.py")
F = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(F)
B, S, R2 = F.B, F.S, F.R2
EXCH, H = B.EXCH, X.HEAP_BASE

BODY, BODY_END = 0x2BFD360, 0x2C0045A
PAIR_PRICE = 0x3C11570
HYPER = 0x1108                      # hyper_evm in the exchange (root slot 31)
SMALL = 0x2FD0                      # small_block_context: Option<SealedHeader> of the last small block
NATIVE_Q, ERC20_Q = 0x3730, 0x3748  # capacity, buffer, length
TRANSFERS_ON, UL = 0x37D9, 0x37DA   # l1_transfers_enabled, ul
MULTI_SIG, REMAINING = 0x4018, 0x4138
USDC_LIMIT, EVM_ENABLED = 0x4268, 0x42AD
OK_TAG = 0x1A2
SPOT_SEND_KIND, WITH_DATA_KIND = 3, 4

NATQ, ERCQ = H + 0x2C0000, H + 0x2EA000
PAIRS, LISTED, MSIG, LEFT = H + 0x2EC000, H + 0x2EC400, H + 0x2EC800, H + 0x2ECC00
ARG, DATA, VTABLE = H + 0x2ED000, H + 0x2ED200, H + 0x2EE000
DATA_DROP = 0x7FFF00000000          # an address outside the target: Bytes' drop slot, served and counted
NATIVE_ROW, ERC20_ROW = 0x38, 0xC0
CAP = 3001

B.FIELDS.update({
    SMALL: (4, "small_block_context: Option tag of its header"), SMALL + 8: (8, "its base fee"),
    SMALL + 0x228: (8, "its gas limit"), SMALL + 0x230: (8, "its gas used"),
    NATIVE_Q: (0x18, "l1_to_evm_native_token_queue"), ERC20_Q: (0x18, "l1_to_evm_erc20_queue"),
    MULTI_SIG: (0x20, "multi_sig_tracker"), REMAINING: (0x20, "user_to_evm_to_l1_wei_remaining"),
    0x4268: (8, "initial_usdc_evm_system_balance"), 0x37DA: (1, "hyper_evm.ul"),
    0xD8: (8, "outcome map read by the price route 0x3bf61d0"), 0x120: (8, "same route"),
    0x1B0: (8, "same route"),
})


def put_evm(body, st):
    B.put_state(body, st)
    m = body.m
    mem, w = m.memory, m.memory.write
    rows = len(R2.CONFIGS["plain"][0])
    for token, (address, extra) in st.get("contracts", {}).items():
        row = R2.ROWS + R2.ROW * token
        w(row + 0x12C, 1, 1)
        mem.put_bytes(row + 0x12D, address)
        w(row + 0x141, 1, extra & 0xFF)
    # spot pairs: rows of 32 bytes (base, quote), and the pair list of each token
    pairs = st.get("pairs", [])
    for i, (base, quote, _px) in enumerate(pairs):
        mem.put_bytes(PAIRS + 0x20 * i, struct.pack("<QQQQ", base, quote, 0, 0))
    w(EXCH + 0x98, 8, PAIRS)
    w(EXCH + 0xA0, 8, len(pairs))
    for token in range(rows):
        listed = [i for i, p in enumerate(pairs) if p[0] == token]
        at = LISTED + 0x40 * token
        mem.put_bytes(at, struct.pack("<%dQ" % len(listed), *listed) or b"\0")
        w(R2.ROWS + R2.ROW * token + 0x58, 8, at)
        w(R2.ROWS + R2.ROW * token + 0x60, 8, len(listed))
    body.prices = [p[2] for p in pairs]
    w(EXCH + EVM_ENABLED, 1, st.get("enabled", 1))
    w(EXCH + TRANSFERS_ON, 1, 1)
    w(EXCH + UL, 1, st.get("ul", 0))
    w(EXCH + USDC_LIMIT, 8, st.get("limit", B.M))
    header = st.get("header")
    w(EXCH + SMALL, 4, 2 if header is None else header[0])
    for at, value in zip((8, 0x228, 0x230), (header or (0, 0, 0, 0))[1:]):
        w(EXCH + SMALL + at, 8, value)
    mem.put_bytes(NATQ, bytes(NATIVE_ROW * 8))
    mem.put_bytes(ERCQ, bytes(ERC20_ROW * 16))
    for off, buf, key in ((NATIVE_Q, NATQ, "natives"), (ERC20_Q, ERCQ, "erc20s")):
        n = st.get(key, 0)
        cap = n if st.get("full") else (CAP if key == "natives" else 16)
        for i, v in enumerate((cap, buf if cap else 8, n)):
            w(EXCH + off + 8 * i, 8, v)
    # multi_sig_tracker: a leaf with the addresses at +0x168 and the length at +0x246
    signers = sorted(st.get("multi_sig", ()))
    w(EXCH + MULTI_SIG, 8, B.I64_MIN)
    if signers:
        leaf = bytearray(0x248)
        for i, a in enumerate(signers):
            leaf[0x168 + 20 * i:0x17C + 20 * i] = a
        struct.pack_into("<H", leaf, 0x246, len(signers))
        mem.put_bytes(MSIG, bytes(leaf))
        w(EXCH + MULTI_SIG + 8, 8, MSIG)
    # user_to_evm_to_l1_wei_remaining: a deque of 32-byte rows, address then wei at +0x18
    left = sorted(st.get("remaining", {}).items())
    for i, (a, v) in enumerate(left):
        mem.put_bytes(LEFT + 0x20 * i, a + bytes(4) + struct.pack("<Q", v))
    for i, v in enumerate((len(left), LEFT if left else 8, 0, len(left))):
        w(EXCH + REMAINING + 8 * i, 8, v)
    w(EXCH + 0xB9A, 1, st.get("chain", 0))


def data_bytes(mem, data):
    """`Option<SendToEvmData>`, 0x58 bytes: Bytes {vtable, ptr, len, data}, recipient, gas limit, nonce, chain."""
    if data is None:
        return bytes(0x58)
    raw, recipient, gas, nonce, chain = data
    mem.put_bytes(DATA, raw or b"\0")
    mem.put_bytes(VTABLE, struct.pack("<5Q", *[DATA_DROP] * 5))
    return struct.pack("<QQQQ", VTABLE, DATA, len(raw), 0) + recipient + struct.pack("<QQII", gas, nonce, chain, 0)


def changed(m, st, user):
    """The balance rows of a user that are not as before: `token=total:hold:entry_ntl`."""
    now = S.balances(m, user)
    if now is None:
        return "absent"
    before = {t: (tuple(v) + (0,))[:3] for t, v in st["users"].get(user, {}).items()}
    if any(t not in now for t in before):
        raise X.Halt("a balance row is gone")
    return ",".join("%d=%d:%d:%d" % ((t,) + v) for t, v in sorted(now.items()) if before.get(t) != v) or "-"


def read_remaining(mem):
    at = EXCH + REMAINING
    cap, buf, head, n = (mem.read(at + 8 * i, 8) for i in range(4))
    if cap == B.I64_MIN:
        raise X.Halt("the remaining map became a tree")
    out = []
    for j in range(n):
        row = mem.bytes_at(buf + 0x20 * ((head + j) % cap), 0x20)
        out.append("%s=%d" % (row[:20].hex(), int.from_bytes(row[24:], "little")))
    return ",".join(out) or "-"


def queued(mem, st):
    """The rows behind those that were there."""
    out = []
    for off, size, key in ((NATIVE_Q, NATIVE_ROW, "natives"), (ERC20_Q, ERC20_ROW, "erc20s")):
        buf, n = mem.read(EXCH + off + 8, 8), mem.read(EXCH + off + 0x10, 8)
        for i in range(st.get(key, 0), n):
            row = mem.bytes_at(buf + size * i, size)
            wei = int.from_bytes(row[:32], "little")
            if key == "natives":
                out.append("native:%d:%s" % (wei, row[0x20:0x34].hex()))
                continue
            token, vtable, ptr, length = struct.unpack("<QQQQ", row[0x20:0x40])
            data = "-"
            if vtable:
                gas, nonce, chain = struct.unpack("<QQI", row[0x68:0x7C])
                data = "%s/%s/%d/%d/%d" % (mem.bytes_at(ptr, length).hex() if length else "", row[0x48:0x68].hex(),
                                           gas, nonce, chain)
            out.append("erc20:%d:%d:%s:%s:%s:%s" % (token, wei, row[0x80:0x94].hex(), row[0x94:0xA8].hex(),
                                                    row[0xA8:0xBC].hex(), data))
    return ",".join(out) or "-"


def run(body, st, case):
    token, units, sender, dest, data, payer, kind = case
    m = body.m
    R2.reset(body.mach)
    body.reads = set()
    put_evm(body, st)
    mem = m.memory
    arg = bytearray(b"\xa5" * 0xD0)
    struct.pack_into("<QQQQQQ", arg, 0, 0, 0, kind, 0, token, units)
    arg[0x30:0x88] = data_bytes(mem, data)
    arg[0x88:0x9C], arg[0x9C:0xB0] = sender, dest
    arg[0xB0] = payer is not None
    arg[0xB1:0xC5] = payer or bytes(20)
    mem.put_bytes(ARG, bytes(arg))
    mem.put_bytes(R2.OUT, b"\xcc" * 0x70)
    body.drops = 0
    try:
        m.run(BODY, {X.RDI: R2.OUT, X.RSI: EXCH, X.RDX: ARG})
        tag = mem.read(R2.OUT, 2)
        result = "ok" if tag == OK_TAG else "%#x" % tag
    except R2.Panic as exc:
        return "panic:%s" % exc, ["-"] * 9
    bad = sorted((o, c) for o, c in body.reads
                 if not any(f <= o and o + c <= f + s for f, (s, _) in B.FIELDS.items()))
    if bad:
        raise X.Halt("exchange read outside the listed fields: %r" % [(hex(o), c) for o, c in bad[:9]])
    fees = ",".join("%d=%d" % kv for kv in F.read_map(mem, EXCH + 0x5B0, 8)) or "-"
    text = "-"
    if result == "0x105":
        _cap, ptr, n = (mem.read(R2.OUT + 8 + 8 * i, 8) for i in range(3))
        _vcap, vptr, vn = (mem.read(R2.OUT + 0x20 + 8 * i, 8) for i in range(3))
        tried = ["%d=%d" % struct.unpack("<QQ", mem.bytes_at(vptr + 16 * j, 16)) for j in range(vn)]
        text = "%s/%s" % (mem.bytes_at(ptr, n).hex(), ";".join(tried))
    elif result == "0xbf":
        text = "%016x" % mem.read(R2.OUT + 8, 8)
    return result, [text, queued(mem, st), changed(m, st, sender), changed(m, st, dest),
                    changed(m, st, payer) if payer else "-", F.record(mem, payer or sender), fees,
                    read_remaining(mem), str(body.drops)]


def make_body(image, patches=None):
    body = F.make_body(image, patches)
    m = body.m

    def price(mm):
        mm.regs[X.RAX] = body.prices[mm.regs[X.RSI]]

    def drop(mm):
        body.drops += 1

    m.calls[PAIR_PRICE] = price
    m.calls[DATA_DROP] = drop
    return body


# ---------------------------------------------------------------- corpus
U, V, P = B.addr(0x51), B.addr(0x52), B.addr(0x53)
USDC, PURR, ABC, HYPE, ZERO, BIG = 0, 1, 2, 3, 4, 5    # wei decimals 8, 5, 2, 8, 0, 18
NATIVE = b"\x22" * 20
CONTRACTS = {USDC: (B.addr(0xC0), 10), PURR: (B.addr(0xC1), 0), ABC: (B.addr(0xC2), -2), ZERO: (B.addr(0xC4), 18),
             BIG: (B.addr(0xC5), -7)}
E8 = 10 ** 8
RICH = {USDC: (10 ** 11, E8), PURR: (10 ** 9, 5), ABC: (10 ** 6, 100), HYPE: (10 ** 10, 0), ZERO: (10 ** 6, 0),
        BIG: (B.M, B.M // 2)}
BASE = {"users": {U: RICH, V: {}, P: {HYPE: (5000, 0)}}, "records": {U: 0}, "native": HYPE, "contracts": CONTRACTS}


def state(**changes):
    return {**BASE, **changes}


def balances(**changes):
    names = {"USDC": USDC, "PURR": PURR, "ABC": ABC, "HYPE": HYPE}
    rows = {**RICH, **{names[k]: v for k, v in changes.items()}}
    return {U: {t: v for t, v in rows.items() if v is not None}, V: {}, P: {HYPE: (5000, 0)}}


HYPE_PAIR = [(HYPE, USDC, 25 * 10 ** 6)]
STATES = {
    "base": state(),
    "off": state(enabled=0),
    "multi_sig": state(multi_sig={U, P}),
    "other_multi_sig": state(multi_sig={V}),
    "no_native": state(native=None),
    "no_contracts": state(contracts={}),
    "erc20s_9": state(erc20s=9), "erc20s_10": state(erc20s=10), "erc20s_full": state(erc20s=4, full=1),
    "natives_2999": state(natives=2999), "natives_3000": state(natives=3000),
    "natives_full": state(natives=2, full=1),
    "ul": state(ul=1),
    "limit": state(limit=2 * E8, users={**BASE["users"], B.prefixed(0x20, 0): {USDC: (E8, 0)}}),
    "limit_0": state(limit=0),
    "header_busy": state(header=(1, 10 ** 9, 3_000_000, 3_000_000)),
    "header_half": state(header=(1, 10 ** 9, 3_000_000, 1_500_000)),
    "header_idle": state(header=(1, 112_000_000, 3_000_000, 0)),
    "header_dear": state(header=(1, 4 * 10 ** 14, 3_000_000, 1_500_001)),
    "header_no_fee": state(header=(0, 10 ** 9, 3_000_000, 3_000_000)),
    "header_dear_cap": state(header=(1, 5 * 10 ** 14, 2, 1)),
    "header_over_cap": state(header=(1, 5 * 10 ** 14 + 1, 2, 1)),
    "hype_exact": state(users=balances(HYPE=(2000, 0))), "hype_short": state(users=balances(HYPE=(1999, 0))),
    "hype_held": state(users=balances(HYPE=(3000, 1001))), "hype_none": state(users=balances(HYPE=None)),
    "hype_none_price": state(users=balances(HYPE=None), pairs=HYPE_PAIR),
    "hype_none_quote": state(users=balances(HYPE=None), pairs=HYPE_PAIR, qts={USDC: 0}),
    "hype_none_quote_dear": state(users=balances(HYPE=None), pairs=HYPE_PAIR, qts={USDC: 0},
                                  header=(1, 4 * 10 ** 14, 2, 1)),
    "hype_none_quote_no_price": state(users=balances(HYPE=None), qts={USDC: 0}),
    "hype_none_quote_off": state(users=balances(HYPE=None), pairs=HYPE_PAIR, qts={USDC: 1}),
    "hype_none_quote_abc": state(users=balances(HYPE=None), pairs=HYPE_PAIR, qts={USDC: 0, ABC: 0}),
    "hype_none_quote_poor": state(users=balances(HYPE=None, USDC=(4 * E8, 0)), pairs=HYPE_PAIR, qts={USDC: 0}),
    "unpaid": state(records={U: 1}, pairs=HYPE_PAIR),
    "unpaid_no_price": state(records={U: 1}),
    "unpaid_quote": state(records={U: 1}, pairs=HYPE_PAIR, qts={USDC: 0}),
    "unpaid_hype_quote": state(records={U: 1}, pairs=HYPE_PAIR, qts={USDC: 0, HYPE: 0}),
    "unpaid_quote_short": state(records={U: 1}, pairs=HYPE_PAIR, qts={USDC: 0}, users=balances(HYPE=(4 * 10 ** 6, 0))),
    "remaining": state(remaining={U: 5, V: 7}),
    "remaining_max": state(remaining={U: B.M - 3}),
    "chain_3": state(chain=3, remaining={U: 5}),
    "all_hype": state(users=balances(HYPE=(3 * 10 ** 8, 0))),
}


def system(token, st):
    return NATIVE if st.get("native") == token else B.prefixed(0x20, token)


def one(token, units, st, *, data=None, payer=None, sender=U, dest=None):
    kind = WITH_DATA_KIND if data else SPOT_SEND_KIND
    return token, units, sender, dest or system(token, st), data, payer, kind


WORD = bytes(range(32))
GAS_MOST = 0x0CCCCCCCCCCCCCCB
CALL = (b"\x01\x02\x03", WORD, 500_000, 42, 7)


def cases():
    for name, st in STATES.items():
        for token, units in ((USDC, E8), (USDC, 1), (HYPE, E8), (ABC, 100), (PURR, 5)):
            yield name, one(token, units, st)
        for data in (CALL, (b"", bytes(32), 0, 0, 0)):
            yield name, one(USDC, 3 * E8, st, data=data)
        yield name, one(HYPE, E8, st, data=CALL)
        yield name, one(PURR, 9, st, payer=P)
    st = BASE
    # the decimals of the contract, and a remainder
    for token, units in ((ABC, 99), (ABC, 101), (ABC, 0), (ZERO, 1), (ZERO, 10 ** 6), (BIG, 10 ** 7), (BIG, 10 ** 7 + 1),
                         (BIG, B.M // 2 // 10 ** 7 * 10 ** 7), (USDC, 0), (HYPE, 0), (HYPE, 10 ** 10), (HYPE, 10 ** 10 + 1)):
        yield "base", one(token, units, st)
    for extra in (-128, -20, -19, -18, -8, -3, -1, 0, 1, 7, 18, 63, 64, 77, 78, 100, 127):
        name = "extra_%d" % extra
        STATES.setdefault(name, state(contracts={PURR: (B.addr(0xC1), extra)}))
        for units in (0, 1, 10 ** 3, 10 ** 8):
            yield name, one(PURR, units, STATES[name])
    # 0x29: at most 10^15 units of token 0
    for units in (10 ** 15, 10 ** 15 + 1):
        STATES.setdefault("whale", state(users=balances(USDC=(10 ** 16, 0), PURR=(10 ** 16, 0))))
        for token in (USDC, PURR):
            yield "whale", one(token, units, STATES["whale"])
    # the gas limit of a call with data
    for gas in (0, 1, 100, 101, 200_000, 10 ** 9, 10 ** 12, 10 ** 12 + 1, B.M):
        yield "base", one(PURR, 9, st, data=(b"\xff" * 33, WORD, gas, B.M, 2 ** 32 - 1))
    # addresses of other tokens
    for dest in (NATIVE, B.prefixed(0x20, 1), B.prefixed(0x20, 3)):
        yield "base", one(USDC, 1, st, dest=dest)
    # token 0 between its contract, or its system address, and accounts of the L1
    contract, home = CONTRACTS[USDC][0], B.prefixed(0x20, 0)
    held = {contract: {USDC: (1000, 0), PURR: (1000, 0)}, home: {USDC: (1000, 0), PURR: (1000, 0)}}
    left = {V: 7, U: B.M, home: 9}
    STATES.update({
        "own": state(users={**BASE["users"], **held}, remaining=left),
        "own_chain_3": state(users={**BASE["users"], **held}, remaining=left, chain=3),
        "own_no_contract": state(users={**BASE["users"], **held}, remaining=left, contracts={PURR: CONTRACTS[PURR]}),
        "own_off": state(users={**BASE["users"], **held}, remaining=left, enabled=0),
    })
    for name in ("own", "own_chain_3", "own_no_contract", "own_off"):
        for sender, dest in ((contract, V), (contract, U), (contract, P), (contract, B.addr(0x5F)), (contract, home),
                             (home, V), (home, U), (home, P), (home, contract), (U, V), (U, contract)):
            for token, units in ((USDC, 6), (USDC, 7), (USDC, 8), (USDC, 0), (PURR, 8)):
                yield name, one(token, units, STATES[name], sender=sender, dest=dest)
    rng = random.Random(3918)
    names = [n for n in STATES if not n.startswith(("natives_", "own"))]
    for _ in range(600):
        name = rng.choice(names)
        st = STATES[name]
        token = rng.choice((USDC, USDC, PURR, ABC, HYPE, ZERO, BIG))
        total, hold = st["users"][U].get(token, (0, 0))
        units = rng.choice((rng.randrange(1000), rng.randrange(10 ** 6), rng.randrange(max(total, 1)), total - hold,
                            (total - hold) // 100 * 100, total - hold + 1))
        data = rng.choice((None, None, (rng.randbytes(rng.randrange(70)), rng.randbytes(32),
                                        rng.choice((rng.randrange(10 ** 6), rng.randrange(10 ** 13))),
                                        rng.getrandbits(64), rng.getrandbits(32))))
        yield name, one(token, min(units, B.M), st, data=data, payer=rng.choice((None, None, None, P, V)))
    # Gas above 10^10 units: 0x38c2000 lets it pass up to GAS_MOST, the price of the native token comes next, the
    # conversion of the dollar after it, and the limit of 10^10 last. The price of gas is 10^9, ten gas are a unit.
    dear = (1, 10 ** 9, 3_000_000, 1_500_000)
    STATES.update({
        "unpaid_dear": state(records={U: 1}, pairs=HYPE_PAIR, header=dear),
        "unpaid_dear_no_price": state(records={U: 1}, header=dear),
        "unpaid_dear_hype_quote": state(records={U: 1}, qts={USDC: 0, HYPE: 0}, header=dear),
        "unpaid_dear_overflow": state(records={U: 1}, native=BIG, pairs=[(BIG, USDC, 1)], header=dear),
    })
    for name in ("header_half", "unpaid_dear", "unpaid_dear_no_price", "unpaid_dear_hype_quote", "unpaid_dear_overflow"):
        for gas in (10, 10 ** 11 - 4 * 10 ** 7, 10 ** 11 - 4 * 10 ** 7 + 1, 10 ** 11, 10 ** 11 + 1, 10 * GAS_MOST,
                    10 * GAS_MOST + 1, B.M):
            yield name, one(PURR, 9, STATES[name], data=(b"", WORD, gas, 1, 1))


def state_row(name, st):
    def kv(d):
        return ",".join("%d=%d" % x for x in sorted(d.items())) or "-"

    users = ";".join("%s=%s" % (a.hex(), ",".join("%d:%d:%d" % (t, *v) for t, v in sorted(b.items())))
                     for a, b in st["users"].items())
    unpaid = ",".join(a.hex() for a, f in st["records"].items() if f) or "-"
    contracts = ",".join("%d=%s:%d" % (t, a.hex(), e) for t, (a, e) in sorted(st["contracts"].items())) or "-"
    header = st.get("header")
    header = "-" if header is None else "/".join(map(str, header))
    pairs = ",".join("%d:%d:%d" % p for p in st.get("pairs", ())) or "-"
    left = ",".join("%s=%d" % (a.hex(), v) for a, v in sorted(st.get("remaining", {}).items())) or "-"
    native = "-" if st["native"] is None else str(st["native"])
    signers = ",".join(sorted(a.hex() for a in st.get("multi_sig", ()))) or "-"
    counts = [str(st.get("natives", 0)), str(st.get("erc20s", 0))]
    flags = [str(st.get("enabled", 1)), str(st.get("ul", 0)), str(st.get("limit", B.M)), str(st.get("chain", 0))]
    return "\t".join([name, users, unpaid, native, contracts, signers, *counts, *flags, header, pairs,
                      kv(st.get("qts", {})), left])


STATE_HEAD = ("state\tusers\tunpaid\tnative\tcontracts\tmulti_sig\tnative_rows\terc20_rows\tevm_enabled\tul\tusdc_limit"
              "\tchain\tlast_small_block\tpairs\tquote_token_to_status\tremaining")
CASE_HEAD = ("state\ttoken\tunits\tsender\tdest\tdata\tpayer\tresult\ttext\tqueued\tsender_rows\tdest_rows\tpayer_rows"
             "\trecord\tfees_collected\tremaining\tdata_drops")


def generate(image, patches=None, only=None):
    body = make_body(image, patches)
    out, mix, used = [CASE_HEAD], {}, {}
    for name, case in itertools.islice(cases(), only):
        token, units, sender, dest, data, payer, _ = case
        used[name] = STATES[name]
        result, after = run(body, STATES[name], case)
        mix[result.split("@")[0]] = mix.get(result.split("@")[0], 0) + 1
        text = "-" if data is None else "%s/%s/%d/%d/%d" % (data[0].hex(), data[1].hex(), *data[2:])
        out.append("\t".join([name, str(token), str(units), sender.hex(), dest.hex(), text,
                              payer.hex() if payer else "-", result, *after]))
    states = "\n".join([STATE_HEAD, *(state_row(n, s) for n, s in used.items())]) + "\n"
    return {"states.tsv": states, "cases.tsv": "\n".join(out) + "\n"}, {"rows": len(out) - 1, **mix}


# (name, address, old byte, new byte). Each change must alter cases.tsv or stop the run.
CONTROLS = [
    ("usdc_stopped_at_1", 0x2BFDB36 + 6, 0x00, 0x01),        # cmp byte [+0x37da],0
    ("remaining_on_chain_3", 0x2BFDC55 + 6, 0x03, 0x02),     # cmp byte [+0xb9a],3
    ("enabled_1_to_0", 0x2BFE3E7 + 6, 0x01, 0x00),           # cmp byte [+0x42ad],1
    ("usdc_most_plus_256", 0x2BFEC16 + 3, 0x80, 0x81),       # movabs rcx,10^15
    ("erc20_rows_9_to_10", 0x2BFF5E6 + 7, 0x09, 0x0A),       # cmp qword [+0x3758],9
    ("native_rows_2999_to_3000", 0x2BFF822 + 7, 0xB7, 0xB8),  # cmp qword [+0x3740],2999
    ("charge_most_minus_256", 0x2BFFD86 + 3, 0xE4, 0xE3),    # movabs rax,10^10
    ("gas_limit_200000_to_200001", 0x38C2010 + 1, 0x40, 0x41),
    ("gas_most_minus_1", 0x38C207D + 2, 0xCB, 0xCA),         # movabs rsi,0x0ccccccccccccccb
    ("price_floor_plus_256", 0x421321F + 2, 0xE1, 0xE2),     # mov eax,0x5f5e100
]


def self_test(image, blob, files):
    missed = []
    for name, va, old, new in CONTROLS:
        if blob[image.offset(va)] != old:
            sys.exit("control %s: the byte at %#x is %#x" % (name, va, blob[image.offset(va)]))
        try:
            changed = generate(image, {va: new})[0]["cases.tsv"] != files["cases.tsv"]
        except (X.Halt, X.EvidenceError):
            changed = True
        print("control %-28s %s" % (name, "rejected" if changed else "NOT DETECTED"))
        if not changed:
            missed.append(name)
    if missed:
        sys.exit("not detected: " + ", ".join(missed))


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("--write", "--verify", "--self-test"):
        mode.add_argument(name, action="store_true")
    args = parser.parse_args()
    image, blob = B.load()
    files, stats = generate(image)
    for name, text in files.items():
        if args.write:
            (HERE / name).write_text(text, encoding="utf-8")
        elif (HERE / name).read_text(encoding="utf-8") != text:
            sys.exit("%s differs from the run" % name)
    print("states=%d" % (files["states.tsv"].count("\n") - 1), " ".join("%s=%s" % kv for kv in stats.items()))
    if args.self_test:
        self_test(image, blob, files)


if __name__ == "__main__":
    main()
