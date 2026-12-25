#!/usr/bin/env python3
"""RE-011 #3918: the comparison of USDC behind an EVM block, from the bytes of node #115.

Runs 0x2c71250 from its entry to 0x2c71506, where it turns to the balances of the gas payers. Python serves the block
builder 0x29a6b90, which returns the sends of the case, and the log macro. The comparison 0x2c70160, its calls into the
EVM (`token()` and `balanceOf`) and the move of the sends to `put` (0x2317810) are the target's code, over the state
hooks of RE-011-i3918-transaction-execution.

  python3 emulate.py --write | --verify | --self-test
"""
import argparse
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-011-i3918-transaction-execution"))
from node import NICHE, Node, keccak256, le, q  # noqa: E402
from machine import ROOT, RDI, RSI, STACK_TOP, X, Halt  # noqa: E402

AFTER_BLOCK, BALANCES = 0x2C71250, 0x2C71506
CHECK, BUILDER, LOG = 0x2C70160, 0x29A6B90, 0x4524E40
NO_USER, NO_USER_ONCE = 0x64FD958, 0x64FD9A8        # the default of a user without balances, and its Once
EVM = 0x1108
NATIVE, TOKENS, TA2, USERS = 0x80, 0xA8, 0x398, 0x3F0
QUEUE, PUT, UB, UL, DELAYED, LIMIT, CHAIN = 0x3748, 0x3780, 0x37B8, 0x37DA, 0x40C0, 0x4268, 0xB9A
SPOT_SEND = 0xBF
M64, M256 = (1 << 64) - 1, (1 << 256) - 1
WALLETS = {2: "0b80659a4076e9e93c7dbe0f10675a16a3e5c206", 3: "6b9e773128f453f5c2c60935ee2de2cbc5390a24"}
USDC = {2: "2b3370ee501b4a559b57d449569354196457d8ab", 3: "b88339cb7199b77e23db6e890353e22632ba630f"}
SYSTEM, HYPE = b"\x20" + bytes(19), b"\x22" * 20
P, Q2, RESERVE = b"\xa1" * 20, b"\xb2" * 20, b"\x7e" * 20


def word(v):
    return v if isinstance(v, bytes) and len(v) == 32 else v.rjust(32, b"\0") if isinstance(v, bytes) else v.to_bytes(32, "big")


def returns(data):
    """Code that returns `data` whatever the call asks."""
    out = b""
    for at in range(0, len(data), 32):
        out += b"\x7f" + data[at:at + 32].ljust(32, b"\0") + b"\x61" + at.to_bytes(2, "big") + b"\x52"
    return out + b"\x61" + len(data).to_bytes(2, "big") + b"\x5f\xf3"


def only(selector, code):
    """`code` for this selector, a revert for any other."""
    return b"\x5f\x35\x60\xe0\x1c\x63" + bytes.fromhex(selector) + b"\x14\x60\x11\x57\x5f\x5f\xfd\x5b" + code


MAPPED = bytes.fromhex("600435" "5f52" "6009602052" "60405f20" "54" "5f52" "60205ff3")   # sload(keccak(who . 9))
ERC20 = only("70a08231", MAPPED)
REVERT, HALT = b"\x5f\x5f\xfd", b"\xfe"


def opcode_reader(op):
    """The balance of the wallet from its slot, for anyone else the value of `op`."""
    return b"\x60\x04\x35\x73" + RESERVE + b"\x14\x60\x32\x57" + MAPPED + b"\0" * (0x32 - 28 - len(MAPPED)) + \
        b"\x5b" + op + b"\x5f\x52\x60\x20\x5f\xf3"


def slot(who):
    return int.from_bytes(keccak256(who.rjust(32, b"\0") + word(9)), "big")


class Stop(Exception):
    pass


class After(Node):
    def __init__(self, image, case, patches=None):
        wallet, token = case["wallet"], case["token"]
        accounts = {}
        if case["wallet_code"] is not None:
            accounts[wallet] = [1, 0, case["wallet_code"]]
        if case["token_code"] is not None:
            accounts[token] = [1, 0, case["token_code"]]
        storage = {(token, slot(who)): v for who, v in case["slots"].items() if v}
        super().__init__(image, accounts, storage, patches=patches)
        m, mem = self.m, self.mem
        self.case = case
        self.at = at = m.bump(0x6000)
        mem.put_bytes(at, bytes(0x6000))
        mem.put_bytes(at + EVM, mem.bytes_at(self.state, 0x2200))
        put = lambda off, data: mem.put_bytes(at + off, data)  # noqa: E731

        def vec(rows):
            to = m.bump(max(len(b"".join(rows)), 8))
            mem.put_bytes(to, b"".join(rows))
            return to
        if case["native"] is not None:
            put(NATIVE, q(1, case["native"]))
        rows = [bytearray(0x158) for _ in range(case["tokens"])]
        if rows and case["extra"] is not None:
            rows[0][0x12C:0x142] = b"\1" + wallet + struct.pack("b", case["extra"])
        put(TOKENS, q(len(rows), vec(rows), len(rows)))
        ta2 = [q(t).ljust(0x78, b"\0") + who + bytes(0x1C) for t, who in sorted(case["reserves"].items())]
        put(TA2, q(len(ta2), vec(ta2) if ta2 else 8, 0, len(ta2)))
        # the only user of the spot state is the one with the balance
        total = case["spot"]
        if total is not None:
            holder, amount = total
            balances = [q(t, a, 0, 0) for t, a in sorted({7: 5, **({0: amount} if amount is not None else {})}.items())]
            entry = q(len(balances), vec(balances), 0, len(balances)).ljust(0x58, b"\0") + holder + bytes(4)
            put(USERS, q(1, vec([entry]), 1))
        else:
            put(USERS, q(0, 8, 0))
        mem.put_bytes(NO_USER, q(0, 8, 0, 0))
        mem.put_bytes(NO_USER_ONCE, bytes(4))
        put(CHAIN, bytes([case["chain"]]))
        put(LIMIT, q(case["limit"]))
        put(UB, le(case["ub"]))
        put(UL, bytes([case["ul"]]))
        put(QUEUE, self.erc20_rows(case["queue"], vec))
        puts = [who + bytes(4) + q(v) for who, v in sorted(case["put"].items())]
        put(PUT, q(len(puts), vec(puts) if puts else 8, 0, len(puts)))
        put(DELAYED, self.delayed(case["delayed"], vec))
        self.sends = q(len(case["sends"]), vec([bytes(32) + q(t, a) + who + bytes(4) for t, a, who in case["sends"]]),
                       len(case["sends"]))
        self.logs, self.checked = [], None
        m.hook(BUILDER, self.h_builder)
        m.hook(LOG, lambda mm: self.logs.append(mm.regs[RDI]))
        enter = m.enter

        def spy(target):
            if target == CHECK:
                self.checked = m.regs[RDI]
            return enter(target)
        m.enter = spy

    def erc20_rows(self, queue, vec):
        rows = [(le(wei) + bytes(0x60) + SYSTEM + to + bytes(20)).ljust(0xC0, b"\0") for wei, to in queue]
        return q(len(rows), vec(rows), len(rows))

    def delayed(self, times, vec):
        """action_delayer: for each time the rows of 0x148 bytes, the action at +0x10 and its user at +0x110."""
        out = []
        for i, rows in enumerate(times):
            rows = [(bytes(0x10) + struct.pack("<II", tag, 0) + q(token, amount)).ljust(0x110, b"\0") + who + bytes(0x24)
                    for tag, token, amount, who in rows]
            out.append(q(i, 0, len(rows), vec(rows), len(rows)))
        return q(len(out), vec(out) if out else 8, 0, len(out))

    def h_builder(self, m):
        self.mem.put_bytes(m.regs[RDI], (self.sends + q(0, 8, 0, 0, 8, 0, 0)).ljust(0x80, b"\0"))

    def run_case(self):
        m, mem, at = self.m, self.mem, self.at
        m.regs = [X.POISON] * 16
        m.regs[4] = STACK_TOP - 0x8000
        m.push(X.RETURN_SENTINEL)
        m.regs[RDI], m.regs[RSI], m.regs[2] = m.bump(0x40), at, 0
        m.go(AFTER_BLOCK, (BALANCES, X.RETURN_SENTINEL))
        if m.last == X.RETURN_SENTINEL or self.checked is None:
            raise Halt("the end of the comparison was not reached")
        frame = m.regs[4]
        cap, ptr, count = struct.unpack("<3Q", mem.bytes_at(frame + 0x30, 24))
        sends = []
        for i in range(count):
            row = mem.bytes_at(ptr + 0x48 * i, 0x48)
            sends.append((*struct.unpack_from("<QQ", row, 32), row[48:68]))
        cap, ptr, head, count = struct.unpack("<4Q", mem.bytes_at(at + PUT, 32))
        if cap == NICHE:
            raise Halt("`put` became a tree")
        put = []
        for i in range(count):
            row = mem.bytes_at(ptr + 0x20 * ((head + i) % cap), 0x20)
            put.append((row[:20], struct.unpack_from("<Q", row, 24)[0]))
        tag = mem.read(self.checked, 8)
        return {"tag": tag, "rest": int.from_bytes(mem.bytes_at(self.checked + 8, 32), "little") if tag == 1 else 0,
                "ub": int.from_bytes(mem.bytes_at(at + UB, 32), "little"), "ul": mem.read(at + UL, 1), "put": put, "sends": sends,
                "logs": [v & 0xFFFFFFFF for v in self.logs]}


def base(chain=0, **changes):
    wallet = bytes.fromhex(WALLETS.get(chain, "c3" * 20))
    token = bytes.fromhex(USDC.get(chain, "d4" * 20))
    case = dict(chain=chain, native=150, tokens=1, extra=-2, wallet=wallet, token=token, reserves={}, spot=(SYSTEM, 10**9),
                wallet_code=only("fc0c546a", returns(word(token))), token_code=ERC20, slots={wallet: 10**7}, limit=10**9, ub=0, ul=0,
                queue=[], put={}, delayed=[], sends=[])
    bad = set(changes) - set(case)
    if bad:
        raise KeyError(bad)
    return {**case, **changes}


def written():
    own = {n: base(n) for n in range(4)}
    for n in range(4):
        b = own[n]
        yield "chain", b
        yield "reserve", base(n, reserves={0: RESERVE}, slots={b["wallet"]: 10**7, RESERVE: 77})
        yield "other-wallet", base(n, wallet=P, slots={P: 10**7})
        yield "other-token", {**base(n, token=Q2), "slots": {b["wallet"]: 10**7}}
        yield "no-code-of-token", {**b, "token_code": None}
        yield "no-code-of-wallet", {**b, "wallet_code": None}
        # what is said and what the slot holds
        yield "said-more", base(n, token_code=returns(word(10**7 + 1)))
        yield "said-the-same", base(n, token_code=returns(word(10**7)))
        yield "slot-has-a-flag", base(n, token_code=returns(word(10**7)), slots={b["wallet"]: 10**7 | 1 << 255})
    wallet, token = own[0]["wallet"], own[0]["token"]
    yield "no-tokens", base(tokens=0)
    yield "no-contract", base(extra=None)
    for extra in (-1, -3, 0, 2, 126, -128):
        yield "extra", base(extra=extra)
    for native in (None, 0, 7):
        for holder in (SYSTEM, HYPE, P):
            yield "native", base(native=native, spot=(holder, 10**9 + 5))
    yield "nobody", base(spot=None)
    yield "no-row", base(spot=(SYSTEM, None))
    for name, code in (
            ("reverts", REVERT), ("halts", HALT), ("returns-nothing", b"\0"), ("empty", b""), ("31-bytes", returns(word(token)[:31])),
            ("33-bytes", returns(word(token) + b"\1")), ("64-bytes", returns(word(token) + word(1))),
            ("high-bytes", returns(b"\1" + word(token)[1:])), ("byte-11", returns(bytes(11) + b"\1" + token)),
            ("writes", b"\x60\1\x5f\x55" + returns(word(token))),
            ("zero", returns(word(0)))):
        yield "token-" + name, base(wallet_code=code)
        yield "balance-" + name, base(token_code=code)
        yield "balance-0-" + name, base(token_code=code, slots={})
    yield "balance-33-bytes", base(token_code=returns(word(10**7) + b"\1"))
    yield "balance-31-bytes", base(token_code=returns(word(10**7)[:31]), slots={wallet: 10**7 & ~255})
    # what the reserve is said to hold is not compared with a slot; the environment of the calls
    for op in (b"\x43", b"\x42", b"\x48", b"\x45", b"\x46", b"\x33", b"\x32", b"\x3a", b"\x5a", b"\x41", b"\x44", b"\x4a", b"\x34",
               b"\x36", b"\x30", b"\x5f\x40", b"\x5f\x1e", b"\x30\x31", b"\x33\x31"):
        yield "says-" + op.hex(), base(token_code=opcode_reader(op), reserves={0: RESERVE})
    yield "reserve-reverts", base(token_code=opcode_reader(REVERT), reserves={0: RESERVE})
    yield "reserve-is-the-wallet", base(reserves={0: wallet})
    yield "reserve-of-another", base(reserves={3: RESERVE}, slots={wallet: 10**7, RESERVE: 9})
    yield "reserves", base(reserves={0: RESERVE, 3: P}, slots={wallet: 10**7, RESERVE: 9})
    # the terms and their limits
    big = M256 // 100
    for w, r, s in ((big, 0, 0), (big + 1, 0, 0), (M256, 0, 0), (big, 0, 95), (big, 0, 96), (big, 1, 0), (0, big, 95), (0, M256, 0), (0, M256, 1),
                    (1, big, 0), (M256, M256, M64), (0, 0, M64), (M64, M64, M64)):
        yield "sum", base(reserves={0: RESERVE}, slots={wallet: w, RESERVE: r}, spot=(SYSTEM, s))
    for limit in (0, 10**9 - 1, 2 * 10**9, 2 * 10**9 + 1, M64):
        yield "limit", base(limit=limit)
    for sends in ([(0, 10**9, P)], [(0, 10**9 + 1, P)], [(1, 10**9 + 1, P)], [(0, 5, P), (1, 6, P), (0, 7, Q2), (2, 8, P), (0, 9, P)],
                  [(0, M64, P), (0, 1, P)], [(0, M64, P)], [(0, 0, P)], [(1, 5, P), (150, 6, Q2)]):
        for ul in (0, 1):
            for put in ({}, {P: 3}, {P: 10**9 - 30, Q2: 4}, {Q2: M64}):
                yield "sends", base(sends=sends, ul=ul, put=put)
    yield "puts-alone", base(put={P: 10**9})
    yield "puts-and-one", base(put={P: 10**9, Q2: 1})
    yield "puts-overflow", base(put={P: M64, Q2: 1}, limit=0, spot=(SYSTEM, M64))
    send = (SPOT_SEND, 0, 10**9, SYSTEM)
    for name, rows in (("one", [[send]]), ("over", [[(SPOT_SEND, 0, 10**9 + 1, SYSTEM)]]), ("times", [[send], [], [(SPOT_SEND, 0, 1, SYSTEM)]]),
                       ("tag", [[(0xBE, 0, 10**9 + 1, SYSTEM)]]), ("token", [[(SPOT_SEND, 1, 10**9 + 1, SYSTEM)]]),
                       ("user", [[(SPOT_SEND, 0, 10**9 + 1, P)]]), ("huge", [[(SPOT_SEND, 0, 0x0CCCCCCCCCCCCCCC, SYSTEM)]]),
                       ("below-huge", [[(SPOT_SEND, 0, 0x0CCCCCCCCCCCCCCB, SYSTEM)]]),
                       ("saturates", [[(SPOT_SEND, 0, 0x0CCCCCCCCCCCCCCB, SYSTEM)] * 21])):
        yield "delayed-" + name, base(delayed=rows)
        yield "delayed-wide-" + name, base(delayed=rows, slots={wallet: M64 * 40}, ub=5)
    yield "delayed-hype", base(native=0, spot=(HYPE, 10**9), delayed=[[(SPOT_SEND, 0, 3, SYSTEM), (SPOT_SEND, 0, 4, HYPE)]])
    for queue in ([(10**7, wallet)], [(10**7 + 1, wallet)], [(10**7 + 1, P)], [(1, wallet), (2, P), (3, wallet)], [(M256, wallet), (1, wallet)],
                  [(big, wallet), (big, wallet)], [(M256, wallet), (2, wallet), (3, wallet)]):
        yield "queue", base(queue=queue)
        yield "queue-wide", base(queue=queue, slots={wallet: big}, limit=0)
    for ub in (0, 10**9 - 1, 10**9, 10**9 + 1, 1 << 64, 1 << 128, 1 << 200, M256):
        for ul in (0, 1):
            yield "ub", base(ub=ub, ul=ul)
            yield "ub-fails", base(ub=ub, ul=ul, extra=0)
    yield "ub-wide", base(ub=(1 << 200) + 1, slots={wallet: 1 << 200})
    yield "no-contract-stopped", base(extra=None, ul=1, sends=[(0, 5, P), (4, 5, P)], put={P: 1})


def drawn(count=400, seed=37912):
    r = random.Random(seed)
    for _ in range(count):
        chain, wide = r.randrange(4), r.random() < .2
        b = base(chain)
        amount = lambda top=10**9: r.choice([0, 1, r.randrange(top), r.randrange(top), M64 - r.randrange(3) if wide else 7])  # noqa: E731
        slots = {b["wallet"]: amount(10**8)}
        reserves = {}
        if r.random() < .6:
            reserves[r.choice([0, 0, 0, 2])] = RESERVE
            slots[RESERVE] = amount(10**8)
        native = r.choice([None, 0, 1, 150])
        home = HYPE if native == 0 else SYSTEM
        who = lambda: r.choice([P, Q2, RESERVE])  # noqa: E731
        yield "drawn", base(
            chain, native=native, reserves=reserves, slots=slots, spot=(home if r.random() < .9 else P, r.choice([None, amount(), amount()])),
            limit=r.choice([0, amount(), amount(10**10)]), ub=r.choice([0, amount(10**10), 1 << 200]), ul=int(r.random() < .3),
            queue=[(amount(10**6), r.choice([b["wallet"], b["wallet"], P])) for _ in range(r.randrange(3))],
            put={who(): amount(10**8) for _ in range(r.randrange(3))},
            delayed=[[(r.choice([SPOT_SEND, SPOT_SEND, 3]), r.choice([0, 0, 1]), amount(10**8), r.choice([home, home, P]))
                      for _ in range(r.randrange(3))] for _ in range(r.randrange(3))],
            sends=[(r.choice([0, 0, 1, 150]), amount(10**8), who()) for _ in range(r.randrange(4))])


def cases():
    yield from written()
    yield from drawn()


HEAD = ("name\tchain\tnative\textra\twallet\ttoken\treserves\tspot\twallet_code\ttoken_code\tslots\tlimit\tub\tul\tqueue\tput\tdelayed\tsends"
        "\tresult\trest\tub_after\tul_after\tput_after\tsends_after")
RESULT = {0: "short", 1: "ok", 2: "none", 3: "failed"}


def show(rows):
    return ",".join(":".join(v.hex() if isinstance(v, bytes) else str(v) for v in row) for row in rows) or "-"


def line(name, c, out):
    opt = lambda v: "-" if v is None else v.hex() or "empty" if isinstance(v, bytes) else str(v)  # noqa: E731
    return "\t".join((
        name, str(c["chain"]), opt(c["native"]), opt(c["extra"] if c["tokens"] else None), c["wallet"].hex(), c["token"].hex(),
        show(c["reserves"].items()), "-" if c["spot"] is None or c["spot"][1] is None else show([c["spot"]]), opt(c["wallet_code"]),
        opt(c["token_code"]), show(c["slots"].items()), str(c["limit"]), str(c["ub"]), str(c["ul"]), show(c["queue"]),
        show(sorted(c["put"].items())), show([row for rows in c["delayed"] for row in rows]), show(c["sends"]),
        RESULT[out["tag"]], str(out["rest"]), str(out["ub"]), str(out["ul"]), show(out["put"]), show(out["sends"])))


def load():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    return X.Image(blob), blob


def generate(image, patches=None, names=None):
    out = [HEAD]
    for name, case in cases():
        if names and name not in names:
            continue
        got = After(image, case, patches).run_case()
        failed = got["tag"] in (0, 3) and not case["ul"]
        if patches is None and got["logs"].count(3) != failed:
            raise Halt("%s: the log of a new stop: %r" % (name, got))
        out.append(line(name, case, got))
    return "\n".join(out) + "\n"


CONTROLS = [        # name, byte, old, new, the case that must change
    ("extra_decimals_-2_to_-3", 0x2C7031D + 6, 0xFE, 0xFD, "chain"),
    ("native_token_0_to_1", 0x2C70180 + 7, 0x00, 0x01, "native"),
    ("jumps_over_the_reserve", 0x2C705B9, 0x75, 0xEB, "reserve"),
    ("slot_9_to_8", 0x29622D5 + 7, 0x09, 0x08, "chain"),
    ("factor_of_the_wallet", 0x29F5658 + 4, 0x64, 0x65, "chain"),
    ("factor_of_the_queue", 0x2C70A44 + 8, 0x64, 0x65, "queue"),
    ("contract_of_a_queued_row", 0x2C70A67 + 3, 0x94, 0x80, "queue"),
    ("tag_of_a_delayed_send", 0x37C0475 + 7, 0xBF, 0xBE, "delayed-one"),
    ("limit", 0x2C707B9 + 3, 0x68, 0x60, "limit"),
    ("keeps_a_higher_ub", 0x2C71495, 0x75, 0x74, "ub"),
    ("sets_ul", 0x2C714D7 + 7, 0x01, 0x00, "said-more"),
    ("moves_sends_of_token_1", 0x2317865 + 5, 0x00, 0x01, "sends"),
]


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("--write", "--verify", "--self-test"):
        mode.add_argument(name, action="store_true")
    args = parser.parse_args()
    image, blob = load()
    text = generate(image)
    path = HERE / "cases.tsv"
    if args.write:
        path.write_text(text)
    elif path.read_text() != text:
        sys.exit("cases.tsv differs from the run")
    rows = [row.split("\t") for row in text.splitlines()[1:]]
    count = lambda r: sum(row[18] == r for row in rows)  # noqa: E731
    print("cases=%d ok=%d short=%d failed=%d none=%d" % (len(rows), *map(count, ("ok", "short", "failed", "none"))))
    if not args.self_test:
        return
    for name, va, old, new, case in CONTROLS:
        if blob[image.offset(va)] != old:
            sys.exit("control %s: the byte at %#x is %#x" % (name, va, blob[image.offset(va)]))
        plain = [row for row in text.splitlines()[1:] if row.split("\t")[0] == case]
        try:
            changed = generate(image, {va: new}, {case}).splitlines()[1:] != plain
        except (Halt, X.EvidenceError):
            changed = True
        print("control %-26s %s" % (name, "changes rows" if changed else "changes no row"))
        if not changed:
            sys.exit("control %s: not detected" % name)


if __name__ == "__main__":
    main()
