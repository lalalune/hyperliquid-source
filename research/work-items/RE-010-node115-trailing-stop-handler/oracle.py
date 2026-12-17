"""Data-only traces of arm 89. Model the input strings and external calls explicitly."""
from decimal import Decimal, ROUND_HALF_EVEN
from itertools import product
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import order_gate_checks_115 as c

OK = 0x1a2
DIRECT = 0x285d440
TIMED = 0x514a080
LOCAL = {0x520d6d0, 0x28b5a70, 0x518e370, 0x274b760, 0x57c70c0}
COPY = 0x7e000021
USER = b"\x71" * 20
REASON = b"Placing trailing stop orders"


def check(test, why="unexpected trailing-stop state"):
    if not test:
        raise ValueError(why)


class Trace(c.Machine):
    def step(self):
        if self.pc not in (0x28b5c30, 0x518e530):
            return super().step()
        # Tail deallocation of the activation string on a parse error.
        insn = self.image.fetch(self.pc)
        address = self.operand(insn)
        check(insn.key == 0xff and address[4] == 0x64df4a0)
        self.seen.add(self.pc)
        self.call(self.image.slots[address[4]], self.pc)
        sp = self.get(c.cpu.RSP, 64)
        self.pc = self.load(sp, 8)
        self.set_reg(c.cpu.RSP, sp+8)

    def call(self, target, where):
        if target in LOCAL:
            # Enter the timed clone, both activation parsers and both w2 wrappers.
            sp = self.get(c.cpu.RSP, 64)-8
            self.store(sp, 8, self.pc)
            self.set_reg(c.cpu.RSP, sp)
            self.pc = target
            return
        check(target in self.hooks, f"unexpected callee {target:#x} at {where:#x}")
        super().call(target, where)

    def two_byte(self, insn, key, bits, rexr, here):
        if not insn.wide16 or key[1] not in (0x6e, 0x7e, 0xc6):
            return super().two_byte(insn, key, bits, rexr, here)
        operand = self.operand(insn)
        check(self.image.data[insn.modrm] & 56 == 0 and not rexr)
        if key[1] == 0x6e:
            check(operand[0] == "r" and insn.rex & 8)
            self.xmm[0] = struct.pack("<QQ", self.get(operand[1], 64), 0)
        elif key[1] == 0x7e:
            check(operand == ("r", c.RAX))
            self.put(c.RAX, 32, None if self.xmm[0] is None else int.from_bytes(self.xmm[0][:4], "little"))
        else:
            check(operand[0] == "m" and self.image.data[insn.off + insn.size - 1] == 2)
            high = self.load(self.address(operand)+8, 8)
            self.xmm[0] = self.xmm[0][:8] + struct.pack("<Q", high)


def vectors():
    # Low and high sides of both divisors, plus a quantity requiring a 64-bit divide.
    for (digits, size), quote, activation, buy in product(
            [(0, "1"), (2, "0.01"), (2, "0.001"), (2, "0"), (4, "100"),
             (6, "0.000001"), (9, "1")], [0, 1], ["-", "2.25"], [0, 1]):
        yield 1, 1, digits, size, quote, "1.5" if quote else "1%", activation, buy, 1-buy
    for text in ["0%", "0.001%", "50%", "50.001%", "bad", "0.0001%", "1"*101, "_"]:
        yield 1, 1, 2, "1", 0, text, "-", 1, 0
    for text in ["bad", "_", "0", "-1", "2.00015", "2.00025", "1"*101]:
        yield 1, 1, 2, "1", 1, text, "-", 0, 0
        yield 1, 1, 2, "1", 0, "1%", text, 1, 1
    for size in ["bad", "_", "1"*101, "0"*99+"1"]:
        yield 1, 1, 2, size, 0, "1%", "-", 0, 1
    for enabled, asset in [(0, 1), (0, 10000), (1, 10000), (1, 110000)]:
        yield enabled, asset, 2, "1", 0, "2%", "1.25", 1, 0


def probe(image, entry, case, exchange_error=0, bad_asset=False):
    enabled, asset, digits, size, quote, text, activation, buy, reduce = case
    dex, index = (1, 10000) if asset == 110000 else (0, 1)
    inputs = {s: b"" if s == "_" else s.encode() for s in (size, text, activation)}
    allocated, events, parsed, request = {}, [], {}, []
    meta = c.REC2 + dex*0x510
    image.slots[0x64df508] = COPY

    def reg(r):
        return m.get(r, 64)

    def args():
        return reg(c.RDI), reg(c.RSI), reg(c.RDX)

    def string(p, n):
        check(n <= 101)
        return bytes(m.mem[p+i] for i in range(n))

    def owned(header):
        n = m.load(header+16, 8)
        check(m.load(header, 8) == n)
        return string(m.load(header+8, 8), n)

    def store(p, code, value=0):
        c.put(m, p, bytes(112))
        c.put_word(m, p, code, 2)
        c.put_word(m, p+8, value)
        return p

    def alloc(m):
        n = reg(c.RDI)
        check(0 < n <= 101)
        p = c.NODES + 256*len(allocated)
        allocated[p] = n
        return p

    def memcpy(m):
        p, q, n = args()
        check(allocated[p] == n)
        c.put(m, p, string(q, n))
        return p

    def free(m):
        p, n, _ = args()
        check(allocated.pop(p) == n, "allocation length")

    def market(m):
        p, a, dexes = args()
        check((a, dexes, reg(c.RCX)) == (asset, c.STATE+0x7c0, c.STATE+0x90))
        events.append("market")
        if bad_asset:
            return store(p, 0x195)
        store(p, OK, int(asset == 10000))
        c.put_word(m, p+16, index if asset != 10000 else 0)
        return p

    def quantity(m):
        p, q, _ = args()
        check(owned(q) == inputs[size])
        events.append("size")
        if size in ("_", "bad"):
            return store(p, 0xac)
        return store(p, OK, int(Decimal(size)*10**8))

    def decimal(m):
        p, q, n = args()
        s = string(q, n)
        key = "activation" if activation != "-" and "activation" not in events else "price"
        check(s == inputs[activation if key == "activation" else text])
        events.append(key)
        if s in (b"", b"bad"):
            return store(p, 0xb0)
        # A distinct opaque token for each successful decimal result. No
        # assumption about the parser's internal Decimal96 representation.
        marker = bytes(range(len(events), len(events)+16))
        parsed[marker] = Decimal(s.decode())
        store(p, OK)
        c.put(m, p+4, marker)
        return p

    def percent(m):
        p, q, n = args()
        check(string(q, n) == inputs[text])
        events.append("percent")
        if not text.endswith("%") or text == "0.0001%":
            return store(p, 0x13b)
        return store(p, OK, int(Decimal(text[:-1])*1000))

    def scaler(m):
        p, q, mode = args()
        check(mode == 2 and reg(c.RCX) == 6-digits)
        value = parsed[string(q, 16)]
        events.append("scale")
        if value < 0:
            return store(p, 0xac)
        scaled = (value*10**(6-digits)).to_integral_value(rounding=ROUND_HALF_EVEN)
        return store(p, OK, int(scaled))

    def sink(m):
        p, state, user = args()
        check(state == c.STATE and string(user, 20) == USER)
        payload = reg(c.RCX)
        request.extend(struct.unpack("<5QBB", string(payload, 42)))
        events.append("exchange")
        return store(p, exchange_error or OK, 0x98abcdef01234567)

    hooks = {COPY: memcpy, 0x6355830: alloc, 0x635de30: free, 0x46aac00: market,
             0x3be4ba0: quantity, 0x43099f0: decimal, 0x421e240: percent, 0x421e9d0: scaler,
             0x44e0810: lambda m: None, 0x277e390: lambda m: None, 0x57e1600: lambda m: None,
             (0x2c2c5c0 if entry == DIRECT else 0x5569000): sink}
    m = Trace(image, hooks)
    for r, v in [(c.cpu.RSP, c.cpu.STACK), (c.RDI, c.OUT), (c.RSI, c.REC1),
                 (c.RDX, c.KEYP), (c.RCX, c.STATE)]:
        m.set_reg(r, v)
    m.store(c.cpu.STACK, 8, c.cpu.RETURN_MARK)
    c.put(m, c.KEYP, USER)
    for addr, value in [(c.STATE+0x7d0, 2), (c.STATE+0x7c8, c.REC2),
                        (meta+0x50, dex), (meta+8, c.TBL), (meta+16, 2)]:
        c.put_word(m, addr, value)
    m.mem[c.TBL + (index % 10000)*32 + 0x1d] = digits
    m.mem[c.STATE + 0xa71] = enabled
    c.put_word(m, c.REC1, quote)
    for off, name in [(8, text), (0x20, size), (0x38, activation)]:
        at = c.REC1 + off
        if name == "-":
            c.put_word(m, at, 1 << 63)
        else:
            ptr = c.VALS + off*16
            n = len(inputs[name])
            c.put(m, at, struct.pack("<QQQ", n, ptr, n))
            c.put(m, ptr, inputs[name])
    c.put(m, c.REC1+0x50, struct.pack("<IBB", asset, buy, reduce))
    # Follow price-metadata lookup as well as the direct calls listed above.
    m.hooks[0x3d19800] = lambda _: price_digits(m, meta, index, digits)
    check(c.run(m, entry) == "ret")
    tag = m.load(c.OUT, 1)
    check(tag in (6, 15))
    if tag == 6:
        check(request and not exchange_error and m.load(c.OUT+8, 8) == 0x98abcdef01234567)
    status = OK if tag == 6 else m.load(c.OUT+16, 2)
    if status == 0x104:
        check(m.load(c.OUT+32, 8) == len(REASON))
        va = m.load(c.OUT+24, 8)
        check(bytes(image.read_only(va+i) for i in range(len(REASON))) == REASON)
    if request:
        check(request[0] == quote and request[2] == index and request[-2:] == [1-buy, reduce])
    return (status, request, events), m.seen


def price_digits(m, meta, index, digits):
    check(m.get(c.RDI, 64) == meta and m.get(c.RSI, 64) == index and digits <= 6)
    return 6-digits


def compare(blob):
    image = c.cpu.Image(blob)
    events = []
    lines = ["enable asset decimals size price retrace activation buy reduce status kind units perp lots trigger sell close"]
    coverage = {a: set() for a in [DIRECT, TIMED, *sorted(LOCAL)]}
    extra = [(next(vectors()), 0x159, False), (next(vectors()), 0, True)]
    for case, error, invalid in [*((case, 0, False) for case in vectors()), *extra]:
        direct, left = probe(image, DIRECT, case, error, invalid)
        timed, right = probe(image, TIMED, case, error, invalid)
        check(direct == timed, "different requests")
        for address in left | right:
            start = image.fde_of(address)[0]
            coverage[start].add(address)
        status, request, path = direct
        if error:
            check(request and status == error)
        elif invalid:
            check(status == 0x195 and not request)
        else:
            check(bool(request) == (status == OK))
            lines.append(" ".join(map(str, [*case, status, *(request or [0]*7)])))
        events.append(dict(status=status, request=request, calls=path))
    return "\n".join(lines)+"\n", events, coverage
