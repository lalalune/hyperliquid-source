"""The chains of blocks of chains.txt: written ones for single rules and ones drawn from a fixed seed."""
from builder import keccak256  # first: it puts the packet with cases.py on the path
import cases as K
from cases import A, B, C, D, E, ETHER, GWEI, P, STORE, deploy, ops

HYPE, WRITER, WRAPPED = b"\x22" * 20, b"\x33" * 20, b"\x55" * 20
SMALL, BIG = 0, 1
FEE = GWEI // 10
BURN = b"\xfe"                  # halts and uses the whole gas limit


def tx(sender, nonce, to, **k):
    signature = dict(parity=k.pop("parity", nonce & 1), r=k.pop("r", 2**255 + nonce + sender[0]), s=k.pop("s", nonce * 7 + 1))
    k.setdefault("gas", 100_000)
    return dict(K.tx(to, k.pop("data", b""), nonce=nonce, sender=sender, **k), **signature)


def action(payload):
    """sendRawAction(bytes)."""
    word = lambda v: v.to_bytes(32, "big")  # noqa: E731
    return bytes.fromhex("17938e13") + word(32) + word(len(payload)) + payload + bytes(-len(payload) % 32)


def limit_order(asset, buy, price, size, reduce_only, tif, cloid):
    """Version 1, action 1."""
    word = lambda v: v.to_bytes(32, "big")  # noqa: E731
    return b"\x01\0\0\x01" + b"".join(map(word, (asset, buy, price, size, reduce_only, tif, cloid)))


def written():
    """name, accounts, blocks; a block is (lane, seconds, {lane: {sender: transactions}})."""
    rich = {w: [0, 10 * ETHER, b""] for w in (A, B, E)}
    t0 = 1_775_000_000
    log = ops(P(7), P(0), 0x52, P(9), P(32), P(0), 0xA1, P(3), P(0), 0xA0)
    env = ops(0x43, STORE(0), 0x42, STORE(1), 0x48, STORE(2), 0x45, STORE(3), 0x3A, STORE(4), 0x46, STORE(5),
              P(1), 0x43, 0x03, 0x40, STORE(6), 0x41, STORE(7), 0x44, STORE(8))
    yield "empty", rich, [(SMALL, t0, {}), (BIG, t0 + 1, {}), (SMALL, t0 + 1, {}), (SMALL, t0 + 7, {})]
    yield "types", rich, [(SMALL, t0, {}), (SMALL, t0 + 1, {SMALL: {
        A: [tx(A, 0, B, value=5, kind=0), tx(A, 1, B, value=6, kind=1, access=[(C, [1, 2]), (D, [])]), tx(A, 2, B, value=7),
            tx(A, 3, B, kind=0, chain=None, value=8)], B: [tx(B, 0, None, data=deploy(log))]}})]
    code = {C: [1, 0, log], D: [1, 0, ops(P(0), P(0), 0xFD)], K.F: [1, 0, b"\xfe"]}
    yield "receipts", {**rich, **code}, [(SMALL, t0, {SMALL: {
        A: [tx(A, 0, C), tx(A, 1, D), tx(A, 2, K.F), tx(A, 3, C, tip=1), tx(A, 4, C, gas=21_100)], B: [tx(B, 0, C, kind=1)]}}),
        (SMALL, t0 + 2, {SMALL: {A: [tx(A, 5, C)]}})]
    yield "environment", {**rich, C: [1, 0, env]}, [(SMALL, t0, {}), (SMALL, t0 + 3, {SMALL: {A: [tx(A, 0, C, gas=400_000)]}}),
        (BIG, t0 + 3, {BIG: {A: [tx(A, 1, C, gas=400_000)]}}), (SMALL, t0 + 9, {SMALL: {B: [tx(B, 0, C, gas=400_000, kind=0)]}})]
    yield "tips", rich, [(SMALL, t0, {SMALL: {
        A: [tx(A, 0, C, tip=5), tx(A, 1, C, tip=9)], B: [tx(B, 0, C, tip=7), tx(B, 1, C, tip=1)],
        E: [tx(E, 0, C, kind=0, fee=FEE + 7), tx(E, 1, C, kind=1, fee=FEE + 100)]}})]
    yield "nonces", rich, [(SMALL, t0, {SMALL: {A: [tx(A, 1, C), tx(A, 2, C)], B: [tx(B, 0, C), tx(B, 0, D), tx(B, 2, C)]}}),
        (SMALL, t0 + 1, {SMALL: {E: [tx(E, 0, C)]}}), (SMALL, t0 + 2, {SMALL: {A: [tx(A, 0, C), tx(A, 1, C)]}}), (SMALL, t0 + 3, {})]
    yield "below-base-fee", rich, [(SMALL, t0, {SMALL: {A: [tx(A, 0, C, fee=FEE - 1, tip=0), tx(A, 1, C)], B: [tx(B, 0, C)]}}),
        (SMALL, t0 + 1, {})]
    yield "refused", {**rich, D: [0, 30_000, b""]}, [(SMALL, t0, {SMALL: {
        A: [tx(A, 0, C, chain=998), tx(A, 0, C, value=1)], B: [tx(B, 0, C, value=11 * ETHER)], D: [tx(D, 0, C)],
        E: [tx(E, 0, C, gas=20_000), tx(E, 0, C, fee=2 * FEE, tip=3 * FEE), tx(E, 0, C, gas=30_000)]}}), (SMALL, t0 + 1, {})]
    yield "gas-limit", {**rich, C: [1, 0, BURN]}, [
        (SMALL, t0, {SMALL: {A: [tx(A, 0, C, gas=3_000_001), tx(A, 1, C)], B: [tx(B, 0, D, gas=3_000_000)]}}),
        (SMALL, t0 + 1, {SMALL: {A: [tx(A, 0, C, gas=2_000_000, tip=9)], B: [tx(B, 1, C, gas=2_000_000), tx(B, 2, C)]}}),
        (SMALL, t0 + 2, {}), (BIG, t0 + 2, {BIG: {A: [tx(A, 1, C, gas=3_000_001)]}})]
    burn = lambda who, n, gas: tx(who, n, C, gas=gas, fee=20 * GWEI)  # noqa: E731
    yield "base-fee", {**rich, C: [1, 0, BURN]}, [(SMALL, t0 + i, {SMALL: {A: [burn(A, i, 2_900_000)]}}) for i in range(5)] + [
        (BIG, t0 + 5, {}), (SMALL, t0 + 6, {}), (SMALL, t0 + 7, {SMALL: {A: [burn(A, 5, 1_504_000)]}}), (SMALL, t0 + 8, {}),
        (SMALL, t0 + 9, {})]
    both = [tx(A, 0, C), tx(A, 1, C), tx(A, 2, C)]
    yield "two-lanes", rich, [(SMALL, t0, {SMALL: {A: both[:2], B: [tx(B, 1, C)]}, BIG: {A: both, B: [tx(B, 0, C)]}}),
        (BIG, t0, {}), (SMALL, t0 + 1, {}), (BIG, t0 + 1, {BIG: {E: [tx(E, 1, C)]}}), (SMALL, t0 + 2, {SMALL: {E: [tx(E, 0, C)]}}),
        (BIG, t0 + 2, {})]
    yield "deposit", rich, [(SMALL, t0, {SMALL: {A: [tx(A, 0, HYPE, value=ETHER), tx(A, 1, HYPE, value=1), tx(A, 2, HYPE)]}})]
    order = action(limit_order(3, 1, 10**9, 10**8, 0, 2, 0))
    yield "core-writer", rich, [(SMALL, t0, {SMALL: {A: [tx(A, 0, WRITER, data=order), tx(A, 1, WRITER, data=action(b"\x02\0\0\x01")),
        tx(A, 2, WRITER, data=b"\1\2\3\4"), tx(A, 3, WRITER, data=order, gas=40_000), tx(A, 4, WRITER, data=order)],
        B: [tx(B, 0, WRITER, data=order, value=1), tx(B, 1, WRITER, data=order)]}}),
        (BIG, t0, {BIG: {A: [tx(A, 5, WRITER, data=order, value=0), tx(A, 6, HYPE, value=3)]}})]
    call = lambda name, *args: keccak256(name.encode())[:4] + b"".join(  # noqa: E731
        (x if isinstance(x, bytes) else x.to_bytes(32, "big")).rjust(32, b"\0") for x in args)
    yield "wrapped", rich, [(SMALL, t0, {SMALL: {
        A: [tx(A, 0, WRAPPED, value=ETHER), tx(A, 1, WRAPPED, data=call("transfer(address,uint256)", B, 5 * GWEI)),
            tx(A, 2, WRAPPED, data=call("approve(address,uint256)", B, 7 * GWEI)), tx(A, 3, WRAPPED, data=b"\1\2\3\4\5", value=3)]}}),
        (SMALL, t0 + 1, {SMALL: {
            A: [tx(A, 4, WRAPPED, data=call("withdraw(uint256)", ETHER // 2)), tx(A, 5, WRAPPED, data=call("withdraw(uint256)", ETHER)),
                tx(A, 6, WRAPPED, data=call("name()"))],
            B: [tx(B, 0, WRAPPED, data=call("transferFrom(address,address,uint256)", A, E, 6 * GWEI)),
                tx(B, 1, WRAPPED, data=call("transferFrom(address,address,uint256)", A, HYPE, 6 * GWEI))]}})]


def drawn(count, start=0, seed=2906):
    """Chains of five blocks over random programs, with pools that hold gaps, stale rows and rows that cannot run."""
    for i in range(start, start + count):
        d = K.Draw(seed * 1_000_003 + i)
        r = d.r
        rows = {w: [0, r.choice([ETHER, 10 * ETHER, 10**14]), b""] for w in (A, B, E)}
        rows[C], rows[D] = [1, r.choice([0, 1000]), d.program()], [1, r.choice([0, 3]), d.program()]
        nonces, blocks, now = {w: 0 for w in (A, B, E)}, [], 1_775_000_000
        for _ in range(5):
            pools = {}
            for lane in (SMALL, SMALL, BIG)[r.randrange(3):]:
                for who in (A, B, E):
                    if r.random() < .5:
                        first = max(0, nonces[who] + r.choice([-1, 0, 0, 0, 0, 1]))
                        txs = []
                        for n in range(first, first + r.randrange(1, 4)):
                            kind, to = r.choice([0, 1, 2, 2]), r.choice([C, C, D, D, None])
                            data = d.program(1, 5) if to is None else r.randbytes(r.choice([0, 4, 40]))
                            txs.append(tx(who, n, to, data=data, value=r.choice([0, 0, 1, 100]), kind=kind,
                                          gas=r.choice([60_000, 200_000, 800_000, 2_900_000]),
                                          fee=r.choice([FEE - 1, 2 * FEE, 3 * FEE, 5 * FEE]), tip=r.choice([0, 1, FEE // 2]),
                                          r=r.getrandbits(256), s=r.getrandbits(r.choice([256, 200, 8]))))
                            txs[-1]["tip"] = min(txs[-1]["tip"], txs[-1]["max_fee"])
                        nonces[who] = max(nonces[who], n + 1)
                        pools.setdefault(lane, {})[who] = txs
            now += r.choice([0, 1, 1, 2])
            blocks.append((r.choice([SMALL, SMALL, BIG]), now, pools))
        yield "drawn-%d" % i, rows, blocks
