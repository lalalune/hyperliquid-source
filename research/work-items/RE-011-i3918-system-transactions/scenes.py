"""Chains with queued L1-to-EVM transfers: written ones for single rules, drawn ones from a fixed seed."""
from system import keccak256  # first: it puts the packets with chains.py and cases.py on the path
import cases as K
from cases import A, B, C, D, E, ETHER, P, STORE, addr, ops
from chains import tx

HYPE = b"\x22" * 20
USDC = b"\x20" + bytes(19)
OTHER = b"\x20" + bytes(18) + b"\x05"           # the system address of token 5
U, W, T, S = b"\xc1" * 20, b"\xc2" * 20, b"\xc7" * 20, b"\xc4" * 20       # user, wallet contract, ERC-20, reserve
SMALL, BIG = 0, 1
MIN = 10**9
T0 = 1_775_000_000


def assemble(*parts):
    """Bytes, opcodes, ("p", n) pushes, ("to", name) as PUSH2 and ("at", name) as JUMPDEST."""
    out, marks, holes = b"", {}, []
    for p in parts:
        if isinstance(p, tuple) and p[0] == "to":
            holes.append((len(out) + 1, p[1]))
            out += b"\x61\0\0"
        elif isinstance(p, tuple) and p[0] == "at":
            marks[p[1]] = len(out)
            out += b"\x5b"
        else:
            out += ops(p)
    for at, name in holes:
        out = out[:at] + marks[name].to_bytes(2, "big") + out[at + 2:]
    return out


def token(returns=True):
    """An ERC-20 whose balances are in the slot of the address: balanceOf, transfer with a Transfer log."""
    topic = int.from_bytes(keccak256(b"Transfer(address,address,uint256)"), "big")
    return assemble(P(0), 0x35, P(0xE0), 0x1C, 0x80, P(0x70A08231), 0x14, ("to", "balance"), 0x57,
                    P(0xA9059CBB), 0x14, ("to", "transfer"), 0x57, P(0), 0x80, 0xFD,
                    ("at", "balance"), P(4), 0x35, 0x54, P(0), 0x52, P(32), P(0), 0xF3,
                    ("at", "transfer"), P(36), 0x35, 0x33, 0x54, 0x81, 0x81, 0x10, ("to", "short"), 0x57,
                    0x81, 0x90, 0x03, 0x33, 0x55, 0x80, P(4), 0x35, 0x54, 0x01, P(4), 0x35, 0x55,
                    P(0), 0x52, P(4), 0x35, 0x33, P(topic), P(32), P(0), 0xA3,
                    *((P(1), P(0), 0x52, P(32), P(0), 0xF3) if returns else (0x00,)),
                    ("at", "short"), P(77), P(0), 0x52, P(32), P(0), 0xFD)


def wallet(erc):
    """transfer(to, n) and coreReceiveWithData(.., n, ..) forwarded as erc.transfer(to, n); anything else is logged."""
    forward = lambda at: (P(0xA9059CBB), P(0xE0), 0x1B, P(0), 0x52, P(4), 0x35, P(4), 0x52, P(at), 0x35, P(36), 0x52,  # noqa: E731
                          P(32), P(0), P(68), P(0), P(0), addr(erc), 0x5A, 0xF1, ("to", "ok"), 0x57, P(0), 0x80, 0xFD)
    return assemble(P(0), 0x35, P(0xE0), 0x1C, 0x80, P(0xA9059CBB), 0x14, ("to", "plain"), 0x57,
                    P(0x6DDDE35E), 0x14, ("to", "data"), 0x57, 0x00, ("at", "plain"), *forward(36),
                    ("at", "data"), *forward(100), ("at", "ok"), 0x36, P(0), P(0), 0x37, 0x36, P(0), 0xA0, 0x00)


def native(wei=5, user=U):
    return (wei, user)


def erc20(wei=MIN, token=0, system=USDC, contract=W, user=U, data=None, **k):
    if data is not None:
        data = dict(dict(gas=300_000, nonce=7, chain=9, recipient=b"\xdd" * 32), data=data, **k)
    return dict(wei=wei, token=token, system=system, contract=contract, user=user, data=data)


def word(op):
    """Returns 1000 more than the opcode pushes, whatever is called."""
    return ops(op, P(1000), 0x01, P(0), 0x52, P(32), P(0), 0xF3)


LOG_INPUT = ops(0x36, P(0), P(0), 0x37, 0x36, P(0), 0xA0)
LOG_ENV = ops(*(x for op in (0x30, 0x32, 0x33, 0x34, 0x3A, 0x41, 0x42, 0x43, 0x45, 0x46, 0x48, 0x5A)
                for x in (op, P(0), 0x52, P(32), P(0), 0xA0)))
SEES = dict(address=0x30, origin=0x32, caller=0x33, value=0x34, price=0x3A, coinbase=0x41, time=0x42, number=0x43, gaslimit=0x45,
            chain=0x46, basefee=0x48, gas=0x5A, size=0x36, random=0x44, blobfee=0x4A)

SELF_GAS = (0x5A, P(0), 0x52, P(32), P(0), 0xF3)


def written():
    """name, accounts, storage, {token: evm_contract}, {token: (tea, erc)}, blocks of
    (lane, seconds, native queue, ERC-20 queue, pools)."""
    rich, usdc = {HYPE: [0, ETHER, b""], A: [0, ETHER, b""]}, {W: [1, 0, wallet(T)], T: [1, 0, token()]}
    one = lambda n=(), e=(), pools={}, lane=SMALL: [(lane, T0, list(n), list(e), pools)]  # noqa: E731
    yield "native", rich, {}, {}, {}, one([native(), native(0), native(7, B), native(3, HYPE)]) + [
        (SMALL, T0 + 1, [], [], {}), (BIG, T0 + 2, [native(9)], [], {})]
    yield "native-too-much", rich, {}, {}, {}, one([native(ETHER + 1), native(ETHER), native(1)])
    yield "native-no-hype", {}, {}, {}, {}, one([native(1), native(0)])
    yield "native-to-code", {**rich, C: [1, 0, LOG_ENV], D: [1, 0, ops(P(1), STORE(0))], E: [1, 0, ops(P(0), P(0), 0xFD)]}, {}, {}, {}, one(
        [native(5, C), native(5, D), native(5, E), native(5, U)])
    yield "native-huge", {HYPE: [0, 2**128 - 1, b""]}, {}, {}, {}, one([native(2**127), native(2**256 - 1, B), native(2**128, B), native(2**127, B), native(2**127 - 1, B)])
    yield "native-then-user", {**rich, C: [1, 0, LOG_ENV]}, {}, {}, {}, one([native(5, C)], [], {SMALL: {A: [tx(A, 0, C), tx(A, 1, HYPE, value=4)]}})
    yield "both", {**rich, **usdc}, {(T, int.from_bytes(W, "big")): 10**12}, {0: W}, {}, one(
        [native()], [erc20(), erc20(5 * MIN, user=B), erc20(3, data=b"abc")])
    yield "data", {**rich, W: [1, 0, LOG_INPUT]}, {}, {}, {}, one([], [
        erc20(1, data=b""), erc20(2**256 - 1, data=b"x"), erc20(3, data=bytes(range(32)), nonce=2**64 - 1, chain=2**32 - 1),
        erc20(4, data=bytes(range(1, 101)), gas=2_000_000)])
    yield "data-gas", {**rich, W: [1, 0, LOG_ENV]}, {}, {}, {}, one([], [
        erc20(MIN, data=b"", gas=g) for g in (0, 21_000, 23_000, 25_000, 3_000_000, 3_000_001, 2**24, 2**64 - 1)])
    yield "data-gas-big", {**rich, W: [1, 0, LOG_ENV]}, {}, {}, {}, one([], [
        erc20(MIN, data=b"", gas=g) for g in (3_000_001, 2**24, 2**24 + 1, 30_000_000, 30_000_001)], lane=BIG)
    warm = [x for n in (0, 5, 0x0A, 0x0B, 0x100, 0x800, 0x814, 0x815) for x in (0x5A, addr(n.to_bytes(20, "big")), 0x31, 0x50, 0x5A, 0x90, 0x03, P(0), 0x52, P(32), P(0), 0xA0)]
    yield "system-rules", {**rich, W: [1, 0, ops(*warm)], D: [1, 0, ops(P(1), 0x1E)]}, {}, {}, {}, one([native(1, W), native(1, D)], [erc20(MIN), erc20(MIN, contract=D)])
    bad = {**rich, W: [1, 0, ops(P(0), P(0), 0xFD)], C: [1, 0, b"\xfe"]}
    yield "failed", bad, {}, {}, {}, one([], [
        erc20(MIN), erc20(MIN - 1), erc20(MIN, contract=C), erc20(2**255, data=b"z"), erc20(MIN, 5, OTHER),
        erc20(MIN, 5), erc20(MIN, 0, OTHER), erc20(MIN, contract=B)]) + [(BIG, T0 + 1, [], [erc20(7 * MIN, user=B)], {})]
    yield "sender-has-code", {**bad, USDC: [3, 0, b"\0"], OTHER: [9, 5, b""]}, {}, {}, {}, one(
        [native()], [erc20(MIN), erc20(MIN, 5, OTHER, contract=B)])
    yield "sender-nonce-max", {HYPE: [2**64 - 1, ETHER, b""], USDC: [2**64 - 1, 0, b""], OTHER: [2**64 - 2, 0, b""]}, {}, {}, {}, one(
        [native()], [erc20(MIN, contract=B), erc20(MIN, 5, OTHER, contract=B), erc20(MIN, 5, OTHER, contract=B)])
    yield "logs", {**rich, W: [1, 0, ops(LOG_INPUT, P(ETHER), P(0), 0x52, P(int.from_bytes(HYPE, "big")), P(1),
        P(int.from_bytes(keccak256(b"Transfer(address,address,uint256)"), "big")), P(32), P(0), 0xA3)]}, {}, {0: W}, {}, one([], [erc20()])
    # the reserve of an aligned quote token
    slot = lambda who: (T, int.from_bytes(who, "big"))  # noqa: E731
    for name, mine, its in (("empty", 0, 0), ("one", 1, 0), ("all-in-wallet", 10**12 + 7, 0), ("all-in-reserve", 0, 10**12 + 7),
                            ("even", 100, 900), ("near", 101, 900), ("over", 99, 900), ("nine", 1, 8), ("huge", 2**255, 2**255),
                            ("times-90", 2**250, 0), ("times-90-fits", 2**249, 5)):
        yield "reserve-" + name, {**rich, **usdc}, {slot(W): mine, slot(S): its}, {0: W}, {0: (S, T)}, one() + [(SMALL, T0 + 1, [], [], {})]
    yield "reserve-no-contract", {**rich, **usdc}, {slot(W): 50, slot(S): 50}, {}, {0: (S, T)}, one([], [erc20(20)])
    yield "reserve-other-contract", {**rich, **usdc}, {slot(W): 50, slot(S): 50}, {1: W}, {0: (S, T)}, one([], [erc20(20)])
    yield "reserve-topup", {**rich, **usdc}, {slot(W): 100, slot(S): 900}, {0: W}, {0: (S, T)}, one([], [
        erc20(20), erc20(950), erc20(900), erc20(31), erc20(5), erc20(0), erc20(1, data=b"q")]) + [(SMALL, T0 + 1, [], [], {})]
    yield "reserve-topup-other-token", {**rich, **usdc}, {slot(W): 100, slot(S): 900}, {0: W}, {0: (S, T)}, one([], [erc20(20, 5, OTHER), erc20(20)])
    yield "reserve-two", {**rich, **usdc, C: [1, 0, token(False)], D: [1, 0, wallet(C)]}, {
        slot(W): 1000, (C, int.from_bytes(D, "big")): 77, (C, int.from_bytes(E, "big")): 9_999}, {0: W, 5: D}, {0: (S, T), 5: (E, C)}, one([], [
            erc20(90), erc20(4000, 5, OTHER, D)])
    yield "reserve-has-code", {**rich, **usdc, S: [5, 0, b"\0"]}, {slot(W): 1000, slot(S): 9_990}, {0: W}, {0: (S, T)}, one([], [erc20(90)])
    yield "reserve-same", {**rich, **usdc}, {slot(W): 1000}, {0: W}, {0: (W, T)}, one([], [erc20(90)])
    for name, op in SEES.items():
        yield "view-" + name, {**rich, W: [1, 0, LOG_INPUT], T: [1, 0, word(op)]}, {}, {0: W}, {0: (S, T)}, one([], [erc20(2**200)])
    give = lambda n: ops(P(1000), P(0), 0x52, P(500), P(32), 0x52, P(n), P(0), 0xF3)  # noqa: E731
    for name, code in {**{"returns-%d" % n: give(n) for n in (0, 1, 31, 32, 33, 64)}, "reverts": ops(give(32)[:-1], 0xFD), "halts": b"\xfe",
                       "stops": b"\0", "writes": ops(P(5), STORE(0), give(32)), "logs": ops(P(0), P(0), 0xA0, give(32)),
                       "clz": ops(P(1), 0x1E, P(0), 0x52, P(32), P(0), 0xF3), **{"gas-of-%x" % n: ops(P(0), P(0), P(0), P(0), P(n), 0x5A, 0xFA, 0x50, *SELF_GAS) for n in (0, 2, 0x11, 0x12, 0x100, 0x800, 0x814)},
                       "writes-then-reads": ops(P(0), 0x54, P(0), 0x52, P(700), STORE(0), P(32), P(0), 0xF3),
                       "calls": ops(P(32), P(0), P(0), P(0), P(0), addr(C), 0x5A, 0xF1, P(32), P(0), 0xF3),
                       "input": ops(P(36), P(0), P(0), 0x37, P(4), 0x51, P(0xFFFFFF), 0x16, P(0), 0x52, P(32), P(0), 0xF3)}.items():
        yield "view-" + name, {**rich, W: [1, 0, LOG_INPUT], T: [1, 0, code], C: [1, 0, give(32)]}, {}, {0: W}, {0: (S, T)}, one([], [erc20(300)])
    yield "view-no-code", {**rich, W: [1, 0, LOG_INPUT]}, {}, {0: W}, {0: (S, T)}, one([], [erc20(300)])
    yield "view-precompile", {**rich, W: [1, 0, LOG_INPUT]}, {}, {0: W}, {0: (S, (2).to_bytes(20, "big"))}, one([], [erc20(300)])
    yield "view-zero-has-nonce", {**rich, **usdc, bytes(20): [7, 3, b""]}, {slot(W): 1000}, {0: W}, {0: (S, T)}, one([], [erc20(90)])
    yield "view-zero-has-code", {**rich, **usdc, bytes(20): [0, 0, b"\0"]}, {slot(W): 1000}, {0: W}, {0: (S, T)}, one([], [erc20(90)])
    yield "after-user-block", {**rich, **usdc}, {slot(W): 1000}, {0: W}, {0: (S, T)}, one([], [erc20(90)], {SMALL: {A: [tx(A, 0, T, data=bytes.fromhex(
        "70a08231") + S.rjust(32, b"\0")), tx(A, 1, W, data=b"\1\2\3\4")]}}) + [(BIG, T0, [], [erc20(10, user=A)], {}), (SMALL, T0 + 1, [], [], {})]


def drawn(count, start=0, seed=434):
    """Three blocks each: balances and amounts at random, now and then a random program as wallet, token or receiver."""
    for i in range(start, start + count):
        d = K.Draw(seed * 1_000_003 + i)
        r = d.r
        amount = lambda: r.choice([0, 1, 7, 999, MIN - 1, MIN, 5 * MIN, r.randrange(10**12), r.getrandbits(200), r.getrandbits(256)])  # noqa: E731
        maybe = lambda code: code if r.random() < .75 else d.program(1, 5)  # noqa: E731
        rows = {HYPE: [0, r.choice([0, 10**6, ETHER]), b""], A: [0, ETHER, b""], W: [1, 0, maybe(wallet(T))],
                T: [1, 0, maybe(token(r.random() < .8))], C: [1, 0, maybe(token())], D: [1, 3, maybe(wallet(C))]}
        if r.random() < .3:
            rows[U] = [1, 0, d.program(1, 4)]
        storage = {(t, int.from_bytes(w, "big")): r.randrange(10**12) for t in (T, C) for w in (W, S, D, E) if r.random() < .7}
        contracts = {k: v for k, v in ((0, W), (5, D)) if r.random() < .85}
        aligned = {k: v for k, v in ((0, (S, T)), (5, (E, C))) if r.random() < .6}
        blocks = []
        for b in range(3):
            natives = [native(amount(), r.choice([U, B, D])) for _ in range(r.randrange(3))]
            tokens = []
            for _ in range(r.randrange(4)):
                which = r.randrange(2)
                data = r.randbytes(r.choice([0, 1, 32, 40])) if r.random() < .4 else None
                tokens.append(erc20(amount(), (0, 5)[which], (USDC, OTHER)[which], (W, D)[which], r.choice([U, B, A]), data,
                                    gas=r.choice([0, 24_000, 60_000, 200_000, 2_900_000, 4_000_000]), nonce=r.randrange(9),
                                    chain=r.randrange(9), recipient=r.randbytes(32)) if data is not None else
                              erc20(amount(), (0, 5)[which], (USDC, OTHER)[which], (W, D)[which], r.choice([U, B, A])))
            pools = {SMALL: {A: [tx(A, b, r.choice([T, C, W]), data=r.randbytes(4))]}} if r.random() < .3 else {}
            blocks.append((r.choice([SMALL, SMALL, BIG]), T0 + b, natives, tokens, pools))
        yield "drawn-%d" % i, rows, storage, contracts, aligned, blocks
