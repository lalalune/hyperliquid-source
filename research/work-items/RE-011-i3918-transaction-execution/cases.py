"""The transactions of cases.txt: written cases for single rules, and programs drawn from a fixed seed."""
import random

A, B, C, D, E, F = (bytes([x]) * 20 for x in (0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6))
ETHER, GWEI = 10**18, 10**9
WORDS = [0, 1, 2, 3, 31, 32, 255, 256, 2**64 - 1, 2**64, 2**128, 2**255 - 1, 2**255, 2**256 - 1, 2**256 - 2]


def push(v, n=None):
    n = max(1, (v.bit_length() + 7) // 8) if n is None else n
    return bytes([0x5F + n]) + v.to_bytes(n, "big")


def ops(*items):
    """Integers up to 0xff in a list are opcodes; ("p", v) or a big integer pushes; bytes are taken as they are."""
    out = b""
    for x in items:
        out += push(x[1]) if isinstance(x, tuple) else x if isinstance(x, bytes) else bytes([x])
    return out


P = lambda v: ("p", v)  # noqa: E731
STORE = lambda slot: ops(P(slot), 0x55)  # noqa: E731


def addr(a):
    return b"\x73" + a


def call(op, to, gas, value=0, size=0, out=0):
    """CALL family with the input at 0 and the output at 0x40."""
    args = [P(out), P(0x40), P(size), P(0)]
    if op in (0xF1, 0xF2):
        args.append(P(value))
    return ops(*args, addr(to), P(gas), op)


def deploy(code):
    """Init code that returns `code`."""
    return ops(P(len(code)), 0x80, b"\x60\x0b\x5f\x39\x5f\xf3", b"\0" * 0)[:0] + \
        b"\x61" + len(code).to_bytes(2, "big") + b"\x80\x60\x0a\x5f\x39\x5f\xf3" + code


def create(init, value=0, salt=None):
    """Copy `init` into memory 32 bytes at a time, then CREATE or CREATE2."""
    out = b""
    for at in range(0, len(init), 32):
        out += b"\x7f" + init[at:at + 32].ljust(32, b"\0") + ops(P(at), 0x52)
    if salt is None:
        return out + ops(P(len(init)), P(0), P(value), 0xF0)
    return out + ops(P(salt), P(len(init)), P(0), P(value), 0xF5)


def tx(to, data=b"", value=0, gas=300_000, nonce=0, kind=2, fee=3 * GWEI // 10, tip=GWEI // 10, access=(), chain=999,
       sender=A):
    if kind < 2:
        tip = 0
    return {"type": kind, "chain": chain, "nonce": nonce, "from": sender, "to": to, "value": value, "gas": gas,
            "max_fee": fee, "tip": tip, "data": data, "access": list(access)}


def case(name, txs, accounts=None, storage=None, chain=999, number=100, time=1_775_000_000, big=False):
    base = {A: [0, ETHER, b""]}
    base.update(accounts or {})
    return dict(name=name, txs=txs, accounts=base, storage=storage or {}, chain=chain, number=number, time=time, big=big)


def written():
    out = []

    def add(name, code, *txs, storage=None, accounts=None, **kw):
        rows = {C: [1, 5, code]}
        rows.update(accounts or {})
        out.append(case(name, list(txs) or [tx(C)], rows, storage, **kw))

    # -- fees, the recipient of the tip and the sender's account
    out.append(case("transfer", [tx(B, value=1000, gas=21_000)]))
    out.append(case("transfer-to-self", [tx(A, value=1000, gas=21_000)]))
    out.append(case("transfer-legacy", [tx(B, value=1, gas=21_000, kind=0)]))
    out.append(case("legacy-without-chain-id", [dict(tx(B, kind=0), chain=None)]))
    out.append(case("access-list-type", [tx(B, kind=1, access=[(C, [1, 2]), (D, [])])]))
    out.append(case("no-tip", [tx(B, tip=0, fee=GWEI)]))
    out.append(case("tip-cut-by-the-fee-cap", [tx(B, fee=GWEI // 10 + 7, tip=GWEI // 10)]))
    out.append(case("touch-of-missing-account", [tx(B)]))
    out.append(case("tip-to-funded-zero-address", [tx(B)], {bytes(20): [0, 9, b""]}))
    out.append(case("sender-is-emptied", [tx(B, value=ETHER - 21_000 * GWEI // 10, gas=21_000, fee=GWEI // 10, tip=0)]))
    out.append(case("three-in-a-row", [tx(B, value=1), tx(B, value=2, nonce=1), tx(B, value=3, nonce=2)]))
    out.append(case("big-lane-gas", [tx(B, gas=30_000_000, fee=GWEI // 10, tip=0)], big=True))
    for chain in (996, 997, 998):
        out.append(case("chain-%d" % chain, [tx(C, chain=chain)], {C: [1, 0, ops(0x46, STORE(0))]}, chain=chain))
    # -- refused
    for name, t in (("nonce-too-high", tx(B, nonce=1)), ("intrinsic-gas", tx(B, gas=20_999)),
                    ("zero-gas", tx(B, gas=0)), ("calldata-gas", tx(B, b"\0\1", gas=21_019)),
                    ("over-block-gas", tx(B, gas=3_000_001)), ("fee-under-base", tx(B, fee=GWEI // 10 - 1, tip=0)),
                    ("tip-over-fee", tx(B, tip=GWEI)), ("funds", tx(B, value=ETHER)),
                    ("other-chain", tx(B, chain=998)), ("initcode-49153", tx(None, bytes(49153), gas=3_000_000))):
        out.append(case("refused-" + name, [t]))
    out.append(case("refused-nonce-too-low", [tx(B, nonce=1)], {A: [2, ETHER, b""]}))
    out.append(case("refused-nonce-max", [tx(B, nonce=2**64 - 1)], {A: [2**64 - 1, ETHER, b""]}))
    out.append(case("refused-sender-with-code", [tx(B)], {A: [0, ETHER, b"\0"]}))
    out.append(case("refused-missing-sender", [tx(B, sender=E)]))
    out.append(case("initcode-49152", [tx(None, bytes(49152), gas=3_000_000)]))
    # -- block and transaction environment
    for i, op in enumerate((0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3A, 0x3D, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
                            0x48, 0x4A, 0x58, 0x59, 0x5A)):
        add("env-%02x" % op, ops(op, STORE(0)), tx(C, b"abc", value=3))
    add("blockhash", b"".join(ops(P(n), 0x40, STORE(i)) for i, n in enumerate((0, 98, 99, 100, 101, 2**64))))
    add("blockhash-300", b"".join(ops(P(n), 0x40, STORE(i)) for i, n in enumerate((43, 44, 299, 300))), number=300)
    add("blobhash", ops(P(0), 0x49, STORE(0)))
    # -- warm and cold accounts and slots, with the gas left before and after
    warm = lambda who: ops(0x5A, addr(who), 0x31, 0x50, 0x5A, 0x90, 0x03, STORE(0))  # noqa: E731
    for name, who in (("zero", bytes(20)), ("sender", A), ("self", C), ("missing", D)):
        add("balance-gas-" + name, warm(who))
    for n in (1, 9, 10, 11, 17, 18, 0x100, 0x7FF, 0x800, 0x80C, 0x814, 0x815):
        add("balance-gas-%#x" % n, warm(n.to_bytes(20, "big")))
    add("slot-gas", ops(0x5A, P(1), 0x54, 0x50, 0x5A, P(1), 0x54, 0x50, 0x5A, STORE(5), STORE(6), STORE(7)),
        storage={(C, 1): 9})
    add("slot-gas-listed", ops(0x5A, P(1), 0x54, 0x50, 0x5A, STORE(5), STORE(6)), tx(C, access=[(C, [1])]))
    # -- SSTORE: original, first and second value
    for a in (0, 1, 2):
        for b in (0, 1, 2):
            for c in (0, 1, 2):
                add("sstore-%d%d%d" % (a, b, c), ops(P(b), P(1), 0x55, P(c), P(1), 0x55), storage={(C, 1): a})
    add("sstore-2300-left", ops(P(1), P(1), 0x55), tx(C, gas=21_000 + 6 + 2300))
    add("sstore-2301-left", ops(P(1), P(1), 0x55), tx(C, gas=21_000 + 6 + 2301))
    add("refund-cap", b"".join(ops(P(0), P(i), 0x55) for i in range(12)), storage={(C, i): 1 for i in range(12)})
    add("transient", ops(P(7), P(1), 0x5D, P(1), 0x5C, STORE(2)), tx(C), tx(C, nonce=1))
    add("transient-second-transaction", ops(P(1), 0x5C, STORE(2), P(7), P(1), 0x5D), tx(C), tx(C, nonce=1))
    # -- ends of the outer frame
    add("revert-with-data", ops(P(0xAA), P(0), 0x52, P(1), STORE(1), P(32), P(0), 0xFD))
    add("revert-after-refund", ops(P(0), P(1), 0x55, P(0), P(0), 0xFD), storage={(C, 1): 1})
    for name, code in (("invalid", b"\xfe"), ("undefined", b"\x0c"), ("jump", ops(P(1), 0x56)), ("underflow", b"\x01"),
                       ("overflow", b"\x5b\x5f\x5f\x56"), ("returndata", ops(P(1), P(0), P(0), 0x3E)),
                       ("memory", ops(P(1), P(2**40), 0x52)), ("operand", ops(P(1), P(2**64), 0x52)),
                       ("clz", ops(P(1), 0x1E)), ("eof", b"\xef\x00")):
        add("halt-" + name, code)
    add("return-memory", ops(P(100), P(3), 0xF3))
    add("logs", ops(P(0x1122), P(0), 0x52, *(x for n in range(5) for x in ([P(i + 7) for i in range(n)] +
                                                                          [P(n * 9), P(n), 0xA0 + n]))))
    add("logs-dropped-by-a-revert", ops(call(0xF1, D, 50_000), P(0), P(0), 0xA0),
        accounts={D: [1, 0, ops(P(0), P(0), 0xA0, P(0), P(0), 0xFD)]})
    # -- calls
    back = ops(0x33, P(0), 0x52, 0x34, P(32), 0x52, 0x30, P(64), 0x52, 0x32, P(96), 0x52, P(128), P(0), 0xF3)
    for op in (0xF1, 0xF2, 0xF4, 0xFA):
        for value in (0, 3):
            if value and op in (0xF4, 0xFA):
                continue
            add("call-%02x-%d" % (op, value), ops(call(op, D, 60_000, value, 0, 128), STORE(0), P(0x40), 0x51, STORE(1),
                P(0x60), 0x51, STORE(2), P(0x80), 0x51, STORE(3), 0x3D, STORE(4)), accounts={D: [1, 0, back]})
    add("call-value-to-missing", ops(call(0xF1, D, 0, 1), STORE(0)))
    add("call-zero-value-to-missing", ops(call(0xF1, D, 0), STORE(0)))
    add("call-more-than-balance", ops(call(0xF1, D, 9000, 6), STORE(0)))
    add("call-write-in-static", ops(call(0xFA, D, 50_000), STORE(0)), accounts={D: [1, 0, ops(P(1), STORE(0))]})
    add("call-self-recursion", ops(call(0xF1, C, 2**64), STORE(0)), tx(C, gas=3_000_000))
    add("call-halt-inside", ops(call(0xF1, D, 50_000), STORE(0)), accounts={D: [1, 0, b"\xfe"]})
    add("call-revert-restores", ops(call(0xF1, D, 90_000, 2), STORE(0), 0x3D, STORE(1)),
        accounts={D: [1, 0, ops(P(1), STORE(0), P(5), P(0), 0xFD)]})
    # -- precompiles: Cancun has 1 to 10; the addresses above are accounts without code
    for n, data in ((1, bytes(128)), (2, b"abc"), (3, b"abc"), (4, b"abc"), (6, bytes(128)), (7, bytes(96)), (8, b""), (9, (2).to_bytes(4, "big") + bytes(208) + b"\1"),
                    (9, b""), (10, b""), (11, bytes(256)), (12, bytes(160)), (13, bytes(512)), (14, bytes(288)),
                    (15, bytes(384)), (16, bytes(64)), (17, bytes(128)), (0x100, bytes(160))):
        out.append(case("precompile-%#x-%d" % (n, len(data)), [tx(n.to_bytes(20, "big"), data)]))
    out.append(case("precompile-gas-short", [tx((2).to_bytes(20, "big"), b"", gas=21_059)]))
    # -- creation
    run = deploy(ops(P(1), P(2), 0x55))
    out.append(case("deploy", [tx(None, run, value=9), tx(C, nonce=1)]))
    out.append(case("deploy-empty", [tx(None)]))
    out.append(case("deploy-revert", [tx(None, ops(P(3), P(0), 0xFD), value=9)]))
    out.append(case("deploy-halt", [tx(None, b"\xfe")]))
    out.append(case("deploy-ef", [tx(None, deploy(b"\xef\x01"))]))
    out.append(case("deploy-24576", [tx(None, ops(P(24576), P(0), 0xF3), gas=3_000_000 * 2)], big=True))
    out.append(case("deploy-24577", [tx(None, ops(P(24577), P(0), 0xF3), gas=3_000_000 * 2)], big=True))
    out.append(case("deploy-code-gas-short", [tx(None, ops(P(1000), P(0), 0xF3), gas=100_000)]))
    out.append(case("deploy-selfdestruct", [tx(None, ops(addr(B), 0xFF), value=9)]))
    made = bytes.fromhex("a24dc96c7cfd9e1c44d482f5fb78d118ff0c53f3")
    out.append(case("deploy-collision-nonce", [tx(None, run)], {made: [1, 0, b""]}))
    out.append(case("deploy-collision-code", [tx(None, run)], {made: [0, 0, b"\0"]}))
    out.append(case("deploy-on-funded-address", [tx(None, run)], {made: [0, 77, b""]}))
    for salt in (None, 5):
        tag = "create" if salt is None else "create2"
        add(tag, ops(create(run, 2, salt), 0x80, STORE(0), 0x3B, STORE(1)))
        add(tag + "-revert", ops(create(ops(P(7), P(0), 0xFD), 0, salt), STORE(0), 0x3D, STORE(1)))
        add(tag + "-then-destroyed", ops(create(ops(addr(B), 0xFF), 2, salt), 0x80, STORE(0), 0x3F, STORE(1)))
        add(tag + "-over-balance", ops(create(run, 6, salt), STORE(0)))
        add(tag + "-nonce-max", ops(create(run, 0, salt), STORE(0)), accounts={C: [2**64 - 1, 5, ops(create(run, 0, salt),
            STORE(0))]})
    add("create2-twice", ops(create(run, 0, 1), STORE(0), create(run, 0, 1), STORE(1)), tx(C, gas=600_000))
    add("create-in-static", ops(call(0xFA, D, 90_000), STORE(0)), accounts={D: [1, 0, create(run)]})
    # -- SELFDESTRUCT
    for name, heir in (("other", B), ("self", C), ("missing", E), ("zero", bytes(20))):
        add("selfdestruct-" + name, ops(addr(heir), 0xFF), storage={(C, 1): 1}, accounts={B: [0, 1, b""]})
    add("selfdestruct-in-static", ops(call(0xFA, D, 90_000), STORE(0)), accounts={D: [1, 3, ops(addr(B), 0xFF)]})
    add("selfdestruct-twice", ops(call(0xF1, D, 90_000), call(0xF1, D, 90_000), STORE(0)),
        accounts={D: [1, 3, ops(addr(B), 0xFF)]})
    # -- accounts that the state-clearing rule removes
    add("empty-account-touched", call(0xF1, D, 0), accounts={D: [0, 0, b""]})
    add("empty-account-read", ops(addr(D), 0x31, addr(D), 0x3F, STORE(0)), accounts={D: [0, 0, b""]})
    for op in (0x3B, 0x3F, 0x31):
        add("query-%02x" % op, b"".join(ops(addr(x), op, STORE(i)) for i, x in enumerate((A, C, D, E, bytes(20)))),
            accounts={D: [1, 8, b"\1\2\3"]})
    return out


BIN = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0A, 0x0B, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1A, 0x1B,
       0x1C, 0x1D]
QUERY = [0x31, 0x3B, 0x3F]


class Draw:
    def __init__(self, seed):
        self.r = random.Random(seed)

    def word(self):
        r = self.r
        return r.choice((lambda: r.choice(WORDS), lambda: r.randrange(40), lambda: r.getrandbits(256),
                         lambda: r.getrandbits(64)))()

    def who(self):
        return self.r.choice([A, B, C, C, D, D, E, F, bytes(20), (4).to_bytes(20, "big")])

    def mem(self):
        return self.r.choice([0, 0, 1, 31, 32, 64, 100, 300])

    def step(self, depth):
        r = self.r
        k = r.randrange(100)
        slot = P(r.randrange(4))
        if k < 20:
            op = r.choice(BIN)
            exp = P(r.randrange(300)) if op == 0x0A else P(self.word())
            return ops(P(self.word()), exp, P(self.word()), op, P(self.mem()), 0x52, 0x50) if op != 0x0A else \
                ops(exp, P(self.word()), op, P(self.mem()), 0x52)
        if k < 24:
            return ops(P(self.word()), P(self.word()), P(self.word()), r.choice([0x08, 0x09]), P(self.mem()), 0x52)
        if k < 38:
            return ops(P(r.choice([0, 0, 1, 2, self.word()])), slot, 0x55)
        if k < 44:
            return ops(slot, 0x54, P(self.mem()), 0x52)
        if k < 48:
            return ops(P(self.word()), slot, 0x5D, slot, 0x5C, P(self.mem()), 0x52)
        if k < 53:
            n = r.randrange(5)
            return ops(*(P(self.word()) for _ in range(n)), P(self.mem()), P(self.mem()), 0xA0 + n)
        if k < 58:
            return ops(addr(self.who()), r.choice(QUERY), P(self.mem()), 0x52)
        if k < 61:
            return ops(P(self.mem()), P(self.mem()), P(self.mem()), addr(self.who()), 0x3C)
        if k < 65:
            return ops(P(self.mem()), P(self.mem()), P(self.mem()), r.choice([0x37, 0x39, 0x5E]))
        if k < 68:
            return ops(P(self.mem()), P(self.mem()), 0x20, slot, 0x55)
        if k < 84:
            op = r.choice([0xF1, 0xF1, 0xF1, 0xF2, 0xF4, 0xFA])
            gas = r.choice([0, 700, 2300, 10_000, 60_000, 2**64])
            got = call(op, self.who(), gas, r.choice([0, 0, 0, 1, 2, 10**30]), self.mem(), self.mem())
            tail = r.choice([ops(slot, 0x55), ops(0x50), ops(0x50, 0x3D, P(0), P(0), 0x3E)])
            return got + tail
        if k < 90 and depth:
            init = r.choice([lambda: deploy(self.program(depth - 1, 3)), lambda: self.program(depth - 1, 3),
                             lambda: ops(addr(self.who()), 0xFF), lambda: b""])()
            return create(init, r.choice([0, 0, 1, 3]), r.choice([None, r.randrange(2)])) + ops(slot, 0x55)
        if k < 91:
            return ops(addr(self.who()), 0xFF)
        if k < 92:
            return bytes([r.choice([0xFE, 0x0C, 0x1E, 0x4B, 0x5C, 0x56, 0xF7])])
        return ops(r.choice([0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3A, 0x3D, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                             0x4A, 0x58, 0x59, 0x5A]), slot, 0x55)

    def program(self, depth=2, longest=9):
        r = self.r
        body = b"".join(self.step(depth) for _ in range(r.randrange(1, longest)))
        end = r.choice([b"", ops(P(self.mem()), P(self.mem()), 0xF3), ops(P(self.mem()), P(self.mem()), 0xF3),
                        ops(P(self.mem()), P(self.mem()), 0xFD)])
        return body + end

    def case(self, name):
        r = self.r
        rows = {A: [0, ETHER, b""], C: [1, r.choice([0, 5, 1000]), self.program()], D: [1, r.choice([0, 3]), self.program()]}
        if r.random() < .5:
            rows[B] = [r.randrange(2), r.randrange(3), b""]
        if r.random() < .3:
            rows[E] = [1, 0, self.program(1, 4)]
        storage = {(w, s): r.choice([1, 2, 2**256 - 1]) for w in (C, D) for s in range(4) if r.random() < .4}
        txs = []
        for i in range(r.choice([1, 1, 2, 3])):
            t = r.choice([0, 1, 2, 2])
            to = r.choice([C, C, C, D, None])
            data = self.program(1, 5) if to is None else bytes(r.randrange(256) for _ in range(r.choice([0, 4, 40])))
            access = [(self.who(), [r.randrange(4) for _ in range(r.randrange(3))]) for _ in range(r.randrange(3))]
            txs.append(tx(to, data, r.choice([0, 0, 1, 100]), r.choice([60_000, 200_000, 800_000, 2_900_000]), i, t,
                          r.choice([1, 2, 5]) * GWEI // 10, r.choice([0, 1, GWEI // 10]), access if t else ()))
        return case(name, txs, rows, storage)


def drawn(count, start=0, seed=3918):
    return [Draw(seed * 1_000_003 + i).case("drawn-%d" % i) for i in range(start, start + count)]


def intrinsic(t):
    """Cancun's price before the first opcode."""
    data = t["data"]
    gas = 21_000 + sum(16 if b else 4 for b in data) + sum(2400 + 1900 * len(keys) for _, keys in t["access"])
    return gas + (32_000 + (len(data) + 31) // 32 * 2 if t["to"] is None else 0)


def modexp():
    """Calls of address 5: written inputs, then lengths and numbers from a fixed seed."""
    r, out = random.Random(5), []
    word = lambda v: v.to_bytes(32, "big")  # noqa: E731
    prime = 2**256 - 2**32 - 977

    def add(name, base, exp, mod, lengths=None, cut=None, gas=200_000):
        sizes = [len(x) for x in (base, exp, mod)] if lengths is None else lengths
        data = b"".join(map(word, sizes)) + base + exp + mod
        out.append(case("modexp-" + name, [tx((5).to_bytes(20, "big"), data[:cut], gas=gas)]))
    n = lambda v, size: v.to_bytes(size, "big")  # noqa: E731
    add("small", b"\3", b"\5", b"\7")
    add("even", b"\3", b"\5", b"\x08")
    add("mod-zero", b"\3", b"\5", b"\0")
    add("mod-one", b"\3", b"\5", b"\1")
    add("exp-zero", b"\3", b"\0", b"\7")
    add("zero-to-zero", b"\0", b"\0", b"\7")
    add("no-base", b"", b"\5", b"\7")
    add("no-exp", b"\3", b"", b"\7")
    add("no-mod", b"\3", b"\5", b"")
    add("no-lengths", b"", b"", b"", cut=0)
    add("cut-lengths", b"\3", b"\5", b"\7", cut=95)
    add("cut-data", n(3, 32), n(5, 32), n(7, 32), cut=150)
    add("fermat", n(3, 32), n(prime - 1, 32), n(prime, 32))
    add("inverse", n(3, 32), n(prime - 2, 32), n(prime, 32))
    add("power-of-two", n(7, 32), n(2**255 + 1, 32), n(2**255, 32))
    add("padded", n(3, 64), n(5, 64), n(7, 64))
    add("wide", n(2**1000 + 7, 128), b"\1\0\1", n(2**1023 + 2**65, 128))
    add("wide-odd", n(2**1000 + 7, 128), b"\1\0\1", n(2**1023 + 1, 128))
    add("long-exp", b"\3", b"\1" + bytes(39), b"\x65")
    add("long-exp-zero-head", b"\3", bytes(33) + b"\5", b"\x65")
    add("least-gas", b"\3", b"\5", b"\7", gas=21_668)
    add("gas-short", b"\3", b"\5", b"\7", gas=21_667)
    for i, lengths in enumerate(((2**64, 1, 1), (1, 2**64, 1), (1, 1, 2**64), (2**256 - 1, 0, 0), (0, 2**256 - 1, 0), (0, 0, 2**255),
                                 (1025, 1, 1), (0, 1025, 0), (0, 2**63, 0), (2**32, 0, 1))):
        add("lengths-%d" % i, b"\3", b"\5", b"\7", lengths=lengths)
    for i in range(40):
        sizes = [r.choice([0, 1, 8, 9, 31, 32, 33, 40, 64, 72]), r.choice([0, 1, 2, 3, 8, 32, 34]), r.choice([1, 7, 8, 24, 32, 33, 64, 72])]
        base, exp, mod = (r.randbytes(s) for s in sizes)
        add("drawn-%d" % i, base, exp, (mod[:-1] + bytes([mod[-1] & 0xFE])) if i % 3 == 0 else mod, gas=2_000_000)
    return out


def opcodes():
    """Every opcode byte five ways: empty stack with 0 to 3 gas, empty stack, 17 words, 17 words with too little gas, and
    17 words inside STATICCALL."""
    r, out = random.Random(115), []
    for op in range(256):
        words = [r.choice([0, 1, 2, 3, 4, 5, 32, 33, 64]) for _ in range(17)]
        body = ops(P(0xABCDEF), P(1), 0x52, *(P(w) for w in words), op)
        body += ops(P(32), 0x55) if op not in (0x56, 0x57) else b""
        rows, storage = {C: [1, 5, body]}, {(C, 1): 3, (D, 1): 3}
        out.append(case("op-%02x-empty" % op, [tx(C, gas=21_000 + r.randrange(4))], {C: [1, 5, bytes([op])]}, storage))
        out.append(case("op-%02x-dry" % op, [tx(C)], {C: [1, 5, bytes([op])]}, storage))
        out.append(case("op-%02x-full" % op, [tx(C, b"\1\2\3")], rows, storage))
        out.append(case("op-%02x" % op, [tx(C, b"\1\2\3")], rows, storage))         # shortened by the caller
        out.append(case("op-%02x-static" % op, [tx(C)], {C: [1, 5, ops(call(0xFA, D, 100_000), STORE(0), 0x3D, STORE(1))],
                                                         D: [1, 5, body]}, storage))
    return out
