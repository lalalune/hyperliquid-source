"""calls.txt: transactions to the three system contracts, run by #115 with the code that it embeds. The code itself is not
written out; only its address stands there."""
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for up in (HERE.parent / "RE-011-i3918-transaction-execution", HERE.parent):
    if (up / "node.py").exists():
        sys.path.insert(0, str(up))
        break
import cases as K  # noqa: E402
from cases import A, B, C, ETHER  # noqa: E402
from node import Node, keccak256  # noqa: E402

SYSTEM = ((0x7CAB27, 0x64FD8F8), (0x7CAAC9, 0x64FD918), (0x7CAB3B, 0x64FD938))     # address, runtime code (Bytes)
HYPE, WRITER, WRAPPED = (bytes([x]) * 20 for x in (0x22, 0x33, 0x55))
MAX = 2**256 - 1
word = lambda v: v.to_bytes(32, "big") if isinstance(v, int) else v.rjust(32, b"\0")  # noqa: E731


RECEIVE = (b"\x00", bytes.fromhex("5a5f5260205fa000"), bytes.fromhex("60075f5260205ffd"), b"\xfe",      # stop, log the gas,
           bytes.fromhex("60095f5260205ff3"), bytes.fromhex("5f5f5f5f5f33612710f15f5260205fa000"),
           bytes.fromhex("60075f526103e85ffd"))        # revert(7), invalid,
                                                                                    # return(9), call back with 10,000 gas


def caller(op, receive):
    """Calls the address in word 0 with the value in word 1 and the data after it, then logs success, the gas that is
    left and the returned data. Called by the wrapped-HYPE contract, it does `receive`."""
    value = "" if op != "f1" else "602035"
    head = "3373" + WRAPPED.hex() + "14" + "60%02x" + "57"
    body = "6040360380" + "60405f37" + "5f5f82" + "5f" + value + "5f355a" + op
    body += "5f525a6020523d6040523d5f60603e3d6060015fa000"
    return bytes.fromhex(head % (len(bytes.fromhex(head % 0 + body))) + body + "5b") + receive


CALLERS = {bytes([0xD0 + i]) * 20: caller("f1", x) for i, x in enumerate(RECEIVE)}
CALLERS[b"\xd8" * 20], CALLERS[b"\xd9" * 20] = caller("fa", b"\0"), caller("f4", b"\0")


def abi(signature, *args):
    return keccak256(signature.encode())[:4] + b"".join(map(word, args))


def raw(payload, offset=32, length=None, tail=None):
    pad = bytes(-len(payload) % 32) if tail is None else tail
    return abi("sendRawAction(bytes)", offset, len(payload) if length is None else length) + payload + pad


def balance_slot(who, slot):
    return int.from_bytes(keccak256(word(who) + word(slot)), "big")


def allowance_slot(owner, spender, slot):
    return int.from_bytes(keccak256(word(spender) + keccak256(word(owner) + word(slot))), "big")


def calls():
    """name, target, value, data, gas"""
    for n in (0, 1, 4, 31, 32, 33, 63, 64, 65, 100, 228, 256, 1000, 5000):
        yield "raw-%d" % n, WRITER, 0, raw(bytes((i * 7 + 1) & 255 for i in range(n)))
    yield "raw-value", WRITER, 1, raw(b"\1\2\3\4")
    for n in range(0, 100, 9):
        yield "raw-cut-%d" % n, WRITER, 0, raw(b"\1\2\3\4")[:n]
    yield "raw-unpadded", WRITER, 0, raw(b"\1\2\3\4", tail=b"")
    yield "raw-tail", WRITER, 0, raw(b"\1\2\3\4", tail=bytes(28) + b"\7" * 40)
    for name, offset in (("0", 0), ("1", 1), ("31", 31), ("33", 33), ("64", 64), ("2^64-1", 2**64 - 1), ("2^64", 2**64), ("max", MAX)):
        yield "raw-offset-" + name, WRITER, 0, raw(b"\1\2\3\4" + bytes(60), offset=offset)
    for name, length in (("0", 0), ("5", 5), ("32", 32), ("33", 33), ("2^64-1", 2**64 - 1), ("2^64", 2**64), ("max", MAX)):
        yield "raw-length-" + name, WRITER, 0, raw(b"\1\2\3\4", length=length)
    for who, name in ((WRITER, "writer"), (HYPE, "hype"), (WRAPPED, "wrapped")):
        for value in (0, 1, ETHER // 2):
            for data in (b"", b"\1", b"\1\2\3", b"\1\2\3\4", b"\xff" * 40):
                yield "%s-plain-%d-%d" % (name, value, len(data)), who, value, data
    f = lambda name, sig, *args, value=0: ("w-" + name, WRAPPED, value, abi(sig, *args))  # noqa: E731
    for g in ("name()", "symbol()", "decimals()", "totalSupply()", "deposit()"):
        yield f(g, g)
        yield f(g + "-value", g, value=5)
        yield f(g + "-more", g, 7)
    for who in (A, B, C, b"\xff" * 32, b""):
        yield f("balanceOf-%s" % (who[:1].hex() or "zero"), "balanceOf(address)", who)
    yield f("balanceOf-value", "balanceOf(address)", A, value=1)
    yield f("balanceOf-short", "balanceOf(address)")
    yield f("allowance", "allowance(address,address)", B, A)
    yield f("allowance-dirty", "allowance(address,address)", b"\xff" * 12 + B, b"\xee" * 12 + A)
    yield f("allowance-short", "allowance(address,address)", B)
    yield f("allowance-value", "allowance(address,address)", B, A, value=1)
    yield "warm-approve-0", WRAPPED, 0, abi("approve(address,uint256)", B, 0)
    yield "warm-approve-1", WRAPPED, 0, abi("approve(address,uint256)", B, 1)
    for v in (0, 1, 1000, 1001, MAX):
        yield f("withdraw-%x" % v, "withdraw(uint256)", v)
        yield f("approve-%x" % v, "approve(address,uint256)", B, v)
        for to in (A, B, C):
            yield f("transfer-%x-%x" % (to[0], v), "transfer(address,uint256)", to, v)
        for src, dst in ((A, B), (B, A), (B, C), (B, B), (C, A), (A, A)):
            yield f("from-%x-%x-%x" % (src[0], dst[0], v), "transferFrom(address,address,uint256)", src, dst, v)
    yield f("from-allowance", "transferFrom(address,address,uint256)", B, C, 501)
    yield f("from-dirty", "transferFrom(address,address,uint256)", b"\xff" * 12 + B, b"\xee" * 12 + C, 5)
    for g, args in (("withdraw(uint256)", 1), ("approve(address,uint256)", 2), ("transfer(address,uint256)", 2),
                    ("transferFrom(address,address,uint256)", 3)):
        yield f(g + "-value", g, *([1] * args), value=1)
        for n in range(args):
            yield f("%s-args-%d" % (g, n), g, *([1] * n))




def through():
    """The same contracts called by a contract, which also sees the gas and the returned data."""
    inner = [("raw", WRITER, 0, raw(b"\1\2\3\4")), ("raw-value", WRITER, 1, raw(b"\1")), ("hype", HYPE, 3, b""), ("hype-0", HYPE, 0, b""),
             ("hype-data", HYPE, 3, b"\1")]
    for name, value, data in (("deposit", 3, b""), ("deposit-0", 0, b""), ("name", 0, abi("name()")), ("symbol", 0, abi("symbol()")),
                              ("decimals", 0, abi("decimals()")), ("total", 0, abi("totalSupply()")),
                              ("balance", 0, abi("balanceOf(address)", A)), ("allowance", 0, abi("allowance(address,address)", B, A)),
                              ("approve", 0, abi("approve(address,uint256)", B, 9)), ("withdraw-0", 0, abi("withdraw(uint256)", 0)),
                              ("withdraw", 0, abi("withdraw(uint256)", 7)), ("withdraw-101", 0, abi("withdraw(uint256)", 101)),
                              ("transfer", 0, abi("transfer(address,uint256)", B, 7)),
                              ("from", 0, abi("transferFrom(address,address,uint256)", B, C, 7))):
        inner.append((name, WRAPPED, value, data))
    for who in CALLERS:
        for name, to, value, data in inner:
            if who[0] in (0xD0, 0xD8, 0xD9) or name.startswith("withdraw"):
                yield "via-%x-%s" % (who[0], name), who, 5, word(to) + word(value) + data


def selectors():
    """One below and one above every selector of the wrapped-HYPE contract, to find all ways to the fallback."""
    known = [int.from_bytes(abi(x), "big") for x in (
        "name()", "symbol()", "decimals()", "totalSupply()", "deposit()", "balanceOf(address)", "withdraw(uint256)",
        "allowance(address,address)", "approve(address,uint256)", "transfer(address,uint256)", "transferFrom(address,address,uint256)")]
    for x in sorted(known):
        for y in (x - 1, x + 1):
            yield "w-selector-%08x" % y, WRAPPED, 1, y.to_bytes(4, "big")
    yield "w-selector-00000000", WRAPPED, 1, bytes(4)
    yield "w-selector-zero-value", WRAPPED, 0, bytes(4)
    yield "w-selector-long", WRAPPED, 0, bytes(100)


INSTALL = 0x434D2C0
BEFORE = ({}, {HYPE: [0, 9, b""], WRITER: [0, 8, b""], WRAPPED: [0, 77, b""]}, {WRAPPED: [5, 77, b"\1\2"], WRITER: [1, 0, b""]})


def install(image, before, patches=None):
    """What the installer 0x434d2c0 writes for the three contracts, by address: [nonce, balance, code, slots]."""
    from node import CODE, RAX, RDI, RDX, RSI, q
    out = {}
    for at, data in SYSTEM:
        n = Node(image, {A: [0, 1, b""], **before}, {}, patches=patches)
        for va, value in (patches or {}).items():              # Node applies them to instructions only
            n.mem.put_bytes(va, bytes([value]))
        mem, codes, row = n.mem, {}, [None, None, None, {}]
        who = mem.bytes_at(at, 20)

        def put_code(m):
            start, size = struct.unpack("<QQ", mem.bytes_at(m.regs[RDX] + 8, 16))
            codes[mem.bytes_at(m.regs[RSI], 32)] = mem.bytes_at(start, size)

        def put_account(m):
            record = mem.bytes_at(m.regs[RDX], 72)
            assert mem.bytes_at(m.regs[RSI], 20) == who
            row[:3] = [int.from_bytes(record[64:], "little"), int.from_bytes(record[:32], "little"), codes[record[32:64]]]

        def put_slot(m):
            key = mem.bytes_at(m.regs[RSI], 52)
            assert key[32:] == who
            row[3][int.from_bytes(key[:32], "little")] = int.from_bytes(mem.bytes_at(m.regs[RDX], 32), "little")

        known = n.h_code

        def code(m):
            if mem.bytes_at(m.regs[RDX], 32) in n.codes:
                return known(m)
            mem.put_bytes(m.regs[RDI], q(5, 0))
            m.regs[RAX] = m.regs[RDI]

        for hook, f in ((0x3C28A90, put_code), (0x3C28D80, put_account), (0x3C287D0, put_slot), (CODE, code)):
            n.m.hook(hook, f)
        n.m.call(INSTALL, n.state, at, data)
        out[who] = row
    return out


def world(image, patches=None):
    system = install(image, {}, patches)
    storage = {(who, slot): v for who, row in system.items() for slot, v in row[3].items()}
    storage.update({(WRAPPED, balance_slot(A, 3)): 1000, (WRAPPED, balance_slot(B, 3)): 2000, (WRAPPED, balance_slot(C, 3)): 10,
                    (WRAPPED, allowance_slot(B, A, 4)): 500, (WRAPPED, allowance_slot(C, A, 4)): MAX})
    accounts = {A: [0, ETHER, b""], **{who: list(row[:3]) for who, row in system.items()}}
    for who, code in CALLERS.items():
        accounts[who] = [1, 1000, code]
        storage[WRAPPED, balance_slot(who, 3)] = 100
        storage[WRAPPED, allowance_slot(B, who, 4)] = 500
    accounts[WRAPPED][1] = 3010 + 100 * len(CALLERS)
    return accounts, storage


def line(case, node, r):
    t, before = case["txs"][0], case["storage"]
    hx = lambda b: b.hex() or "-"  # noqa: E731
    logs = ";".join("%02x,%s,%s" % (who[0], ":".join(x.hex() for x in topics) or "-", hx(data)) for who, topics, data in r["logs"]) or "-"
    slots = ";".join("%02x,%x=%x" % (k[0][0], k[1], node.storage.get(k, 0)) for k in sorted(set(before) | set(node.storage))
                     if before.get(k, 0) != node.storage.get(k, 0)) or "-"
    return "%s %02x %d %d %s %s %d %d %s %s %s" % (case["name"], t["to"][0], t["value"], t["gas"], hx(t["data"]), r["kind"],
                                                   r["spent"], r["refunded"], hx(r["output"]), logs, slots)


def run(image, patches=None, names=None):
    out = ["code %02x %s" % (who[0], code.hex()) for who, code in CALLERS.items()]
    for before in BEFORE:
        for who, row in install(image, before, patches).items():
            old = before.get(who, [0, 0, b""])
            out.append("installed %02x %d %d %d %d %s" % (who[0], old[0], old[1], row[0], row[1], ";".join(
                "%x=%x" % x for x in sorted(row[3].items())) or "-"))
    accounts, storage = world(image, patches)

    def go(call, gas):
        name, to, value, data = call
        # "warm-" has the allowance slot of A and B in the access list, so that an SSTORE of it can cost 100.
        access = [(WRAPPED, [allowance_slot(A, B, 4)])] if name.startswith("warm-") else ()
        case = K.case(name, [K.tx(to, data, value, gas, access=access)], accounts, storage)
        node = Node(image, case["accounts"], case["storage"], patches=patches)
        r = node.transact(case["txs"][0])
        return r, line(case, node, r), K.intrinsic(case["txs"][0])

    for call in (*calls(), *selectors(), *through()):
        if names is not None and call[0] not in names:
            continue
        r, text, floor = go(call, 2_900_000)
        out.append(text)
        if r["kind"] == "halt" or call[0].startswith("via-"):
            continue
        # The least gas that gives the same end, and one less. An SSTORE wants more than 2,300 to be left, so that is
        # not always the gas that was spent.
        bad, good = r["spent"] - 1, r["spent"]
        least, text = go(call, good)[:2]
        if least["kind"] != r["kind"]:
            bad, good = good, good + 2400
            while good - bad > 1:
                middle = (good + bad) // 2
                if go(call, middle)[0]["kind"] == r["kind"]:
                    good = middle
                else:
                    bad = middle
            text = go(call, good)[1]
        out.append(text)
        if bad >= floor:
            out.append(go(call, bad)[1])
    return out


if __name__ == "__main__":
    from x86_115 import load_image
    Path(sys.argv[1]).write_text("\n".join(run(load_image())) + "\n")
