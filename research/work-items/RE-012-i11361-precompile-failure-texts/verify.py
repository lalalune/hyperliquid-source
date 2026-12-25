#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the text that eth_call of #115 gives for a precompile that refuses its input.

The router 0x2a6ab20 runs whole with the real precompile below it. Its status and context text go
through the driver's halt branch (from 0x2966417), then through the eth_call poll or the adapter of
eth_estimateGas, and through the error converter. The pinned ELF is read as data and never executed.
Prints observations.txt and writes vectors.tsv.
"""
import hashlib
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "simulation_reads", HERE.parent / "RE-012-i11361-simulation-reads" / "verify.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
O, G, V, X, H, require = R.O, R.G, R.V, R.X, R.H, R.require
S = O.S

ROUTER, LOOKUP, HALT = 0x2A6AB20, 0x2A6C360, 0x2966417
OUT, PROVIDER, CTX, CALL, RECORD, VTABLE, TEXT, INPUT = (H + 0x90000 + 0x1000 * n for n in range(8))
SHA256 = 0x5BED690
NONE = 1 << 63
FAILED = 0x31
# The callbacks of the Prague registry, by last address byte; `scaled` ones are in 0x46a0eb0's records.
PRAGUE = {1: 0x5C3B800, 5: 0x5C0AC80, 6: 0x5C09750, 7: 0x5C15BA0, 8: 0x5C15CE0, 9: 0x5C165B0, 10: 0x5C3AE10,
          11: 0x5C0FC70, 12: 0x5C100B0, 13: 0x5C10670, 14: 0x5C10B80, 15: 0x5C1AFD0, 16: 0x5C0F770, 17: 0x5C0FBD0}
OSAKA_MODEXP = 0x5C0ABE0

P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
G1 = (0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
      0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1)
G2 = (0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
      0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E,
      0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
      0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE)
ORDER = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


inner_decode = X.decode


class ByteShift:
    """psrldq xmm, imm8: 66 0f 73 /3 ib. O.Machine runs it as a `lanes` step of one operand."""
    op, size = "lanes", 5

    def __init__(self, va, code):
        self.va, self.next, self.a = va, va + 5, code[3] & 7
        self.b, self.count = self.a, code[4]

    def run(self, a, _):
        return a >> 8 * min(self.count, 16)


def decode(read, va):
    code = bytes(read(va, 5))
    if code[:3] == b"\x66\x0f\x73" and code[3] >> 3 == 0x1B:
        return ByteShift(va, code)
    return inner_decode(read, va)


X.decode = decode


def fp(*values):
    return b"".join(v.to_bytes(64, "big") for v in values)


def word(*values):
    return b"".join(v.to_bytes(32, "big") for v in values)


def order_not_r(quadratic):
    """A point on the curve outside the subgroup of order r: the least x with a root (p = 3 mod 4)."""
    x = 1
    while not quadratic:
        y = pow(x ** 3 + 4, (P + 1) // 4, P)
        if y * y % P == (x ** 3 + 4) % P:
            return x, y
        x += 1
    while True:                                      # y^2 = x^3 + 4 + 4u for x in Fp: root of a + 4u
        a = (x ** 3 + 4) % P
        norm = pow(a * a + 16, (P + 1) // 4, P)
        if norm * norm % P == (a * a + 16) % P:
            for sign in (norm, P - norm):
                half = (a + sign) * pow(2, -1, P) % P
                c0 = pow(half, (P + 1) // 4, P)
                if c0 and c0 * c0 % P == half:
                    c1 = 4 * pow(2 * c0, -1, P) % P
                    return x, 0, c0, c1
        x += 1


def bn_order_not_r():
    """A point of the BN254 twist y^2 = x^3 + 3/(9 + u) outside the subgroup, as the precompile reads
    it: imaginary parts first."""
    q = 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47
    inverse = pow(82, -1, q)
    b = 27 * inverse % q, -3 * inverse % q
    x = 1
    while True:                                      # x real, so the right side is (x^3 + b0) + b1 u
        a = (x ** 3 + b[0]) % q
        norm = pow(a * a + b[1] ** 2, (q + 1) // 4, q)
        for sign in (norm, -norm):
            half = (a + sign) * pow(2, -1, q) % q
            c0 = pow(half, (q + 1) // 4, q)
            if c0 and norm * norm % q == (a * a + b[1] ** 2) % q and c0 * c0 % q == half:
                return word(0, x, b[1] * pow(2 * c0, -1, q) % q, c0)
        x += 1


def compressed(x, y):
    head = 0xA0 if y > P - y else 0x80
    raw = bytearray(x.to_bytes(48, "big"))
    raw[0] |= head
    return bytes(raw)


def kzg(commitment, proof, z=0, y=0, good=True):
    digest = bytearray(hashlib.sha256(commitment).digest())
    digest[0] = 1 if good else 2
    return bytes(digest) + word(z, y) + commitment + proof


def cases():
    pad = b"\1" + bytes(63)                          # a field element with a set byte in its padding
    far1, far2 = order_not_r(False), order_not_r(True)
    require((far1[1] ** 2 - far1[0] ** 3 - 4) % P == 0, "point")
    g1, g2, s = fp(*G1), fp(*G2), word(5)
    bad1, bad2 = fp(1, 1), fp(1, 1, 1, 1)
    infinity = b"\xc0" + bytes(47)
    good = compressed(*G1)
    huge = b"\xff" * 32
    yield from ((5, d, l) for d, l in (
        (huge + word(0, 1), "base length over 64 bits"), (word(0, 0) + huge, "modulus length over 64 bits"),
        (huge * 3, "all lengths over 64 bits")))
    yield from ((a, d, l) for a in (6, 7) for d, l in (
        (word(1, 1), "off the curve"), (huge * 2, "not a field element"), (word(1) + huge, "y not a field element")))
    yield 6, word(1, 2, 1, 1), "second point off the curve"
    yield 6, word(1, 1) + huge * 2, "first off the curve, second no field element"
    yield from ((8, d, l) for d, l in (
        (b"\1", "length"), (bytes(193), "length"), (word(1, 1) + bytes(128), "G1 off the curve"),
        (huge + bytes(160), "G1 no field element"), (word(1, 2) + huge + bytes(96), "G2 no field element"),
        (word(1, 2, 1, 1, 1, 1), "G2 off the curve"),
        (word(1, 1) + huge * 4, "G1 off the curve, G2 no field element"),
        (word(1, 2) + bn_order_not_r(), "G2 outside the subgroup"),
        (word(0, 0) + bn_order_not_r(), "G2 outside the subgroup, G1 at infinity"),
        (word(1, 1) + bytes(128) + huge * 6, "first pair off the curve, second no field element")))
    yield from ((9, d, l) for d, l in ((b"", "length"), (bytes(214), "length"), (bytes(212) + b"\2", "final flag")))
    yield from ((10, d, l) for d, l in (
        (b"", "length"), (bytes(193), "length"), (kzg(good, good, good=False), "version byte"),
        (kzg(bytes(48), good), "commitment without the compression bit"),
        (kzg(infinity, bytes(48)), "proof without the compression bit"),
        (kzg(infinity, infinity, ORDER), "z not below the order"), (kzg(infinity, infinity, 0, ORDER), "y not below the order"),
        (kzg(bytes(48), infinity, ORDER), "bad commitment and z")))
    for address, size in ((11, 256), (13, 512), (16, 64), (17, 128)):
        yield from ((address, bytes(n), "length") for n in (0, size - 1, size + 1))
    for address, size in ((12, 160), (14, 288), (15, 384)):
        yield from ((address, bytes(n), "length") for n in (0, size - 1, size + 1))
    yield from ((11, d, l) for d, l in (
        (pad + bytes(192), "padding"), (fp(P, 0) + g1, "x not below p"), (bad1 + g1, "first off the curve"),
        (g1 + bad1, "second off the curve"), (bad1 + pad + fp(0), "first off the curve, padding of second"),
        (bad1 + fp(P, 0), "first off the curve, second no field element")))
    yield from ((12, d, l) for d, l in (
        (pad + fp(0) + s, "padding"), (fp(0, P) + s, "y not below p"), (bad1 + s, "off the curve"),
        (bad1 + bytes(32), "off the curve, scalar 0"), (fp(*far1) + s, "outside the subgroup"),
        (fp(*far1) + bytes(32), "outside the subgroup, scalar 0"), (fp(P, P + 1) + s, "x and y not below p"),
        (bad1 + s + pad + fp(0) + s, "first off the curve, padding of second")))
    yield from ((13, d, l) for d, l in (
        (pad + bytes(448), "padding"), (fp(0, P, 0, 0) + g2, "c1 of x not below p"), (bad2 + g2, "first off the curve"),
        (g2 + bad2, "second off the curve"), (bad2 + pad + bytes(192), "first off the curve, padding of second")))
    yield from ((14, d, l) for d, l in (
        (pad + bytes(192) + s, "padding"), (fp(0, 0, P, 0) + s, "c0 of y not below p"), (bad2 + s, "off the curve"),
        (bad2 + bytes(32), "off the curve, scalar 0"), (fp(*far2) + s, "outside the subgroup"),
        (bad2 + s + pad + bytes(192) + s, "first off the curve, padding of second")))
    yield from ((15, d, l) for d, l in (
        (pad + bytes(320), "padding of G1"), (bytes(128) + pad + bytes(192), "padding of G2"),
        (bad1 + g2, "G1 off the curve"), (g1 + bad2, "G2 off the curve"), (fp(*far1) + g2, "G1 outside the subgroup"),
        (g1 + fp(*far2), "G2 outside the subgroup"), (bad1 + bad2, "both off the curve"),
        (bad1 + pad + bytes(192), "G1 off the curve, padding of G2"),
        (g1 + g2 + pad + bytes(320), "padding in the second pair"),
        (bad1 + g2 + pad + bytes(320), "first pair off the curve, padding in the second"),
        (fp(0, 0) + bad2, "G1 at infinity, G2 off the curve")))
    yield from ((16, d, l) for d, l in ((pad, "padding"), (fp(P), "not below p")))
    yield from ((17, d, l) for d, l in (
        (pad + fp(0), "padding of c0"), (fp(0) + pad, "padding of c1"), (fp(P, 0), "c0 not below p"),
        (fp(0, P), "c1 not below p"), (fp(P) + pad, "c0 not below p, padding of c1")))


class Machine(O.Machine):
    """fs:0x28, the stack protector word, is 0."""


def machine(img, patches):
    m = O.machine(img, patches)
    S.heap(m)
    low, locate = bytearray(0x1000), m.memory.locate
    m.memory.locate = lambda at, count: (low, at) if at < 0x1000 and at + count <= 0x1000 else locate(at, count)
    m.step_limit = 40_000_000

    def cpuid(m):                                    # leaves 1 and 7: no optional instructions
        m.memory.put_bytes(m.regs[X.RDI], bytes(16))
    for leaf in (0x5C66B70, 0x5C66B50):
        m.calls[leaf] = m.slots[leaf] = cpuid

    def sha256(m):                                   # out, self, data, length
        data = m.memory.bytes_at(m.regs[X.RDX], m.regs[X.RCX])
        m.memory.put_bytes(m.regs[X.RDI], hashlib.sha256(data).digest())
    m.calls[SHA256] = m.slots[SHA256] = sha256
    return m


def route(img, last, data, gas=30_000_000, depth=1, scaled=0, callback=None, patches=None, state=None):
    """The router with `data` as the input. Returns the status byte and the context text, or None.
    `last` is the number that the address holds."""
    m = machine(img, patches)
    mem = m.memory
    for at in (OUT, PROVIDER, CTX, CALL, RECORD):
        mem.put_bytes(at, bytes(0x400))
    if state:
        R.world(mem, state)
        mem.put_bytes(PROVIDER + 0x38, mem.bytes_at(R.CTX, 0x50))
    mem.write(PROVIDER, 8, RECORD + 0x100)
    mem.write(PROVIDER + 0x88, 1, scaled)
    mem.write(RECORD + 0x18, 8, callback or PRAGUE.get(last, 0))
    m.calls[LOOKUP] = lambda m: m.regs.__setitem__(X.RAX, RECORD)
    mem.write(CTX + 0x388, 8, depth)
    mem.write(CTX + 0x3A0, 8, NONE)
    for at, value in ((0x50, INPUT), (0x58, INPUT), (0x60, len(data)), (0x80, gas)):
        mem.write(CALL + at, 8, value)
    mem.put_bytes(CALL + 0x90, last.to_bytes(20, "big"))
    if data:
        mem.put_bytes(INPUT, data)
    m.run(ROUTER, {X.RDI: OUT, X.RSI: PROVIDER, X.RDX: CTX, X.RCX: CALL})
    size = mem.read(CTX + 0x3B0, 8)
    text = None if mem.read(CTX + 0x3A0, 8) == NONE else mem.bytes_at(mem.read(CTX + 0x3A8, 8), size)
    return mem.read(OUT + 0x58, 1), text


def halt(img, status, text, patches=None):
    """The driver from the point where it holds the status of the first frame: the halt reason, as
    three words. The context text is at rsp+0x1390."""
    m = machine(img, patches)
    mem, stack = m.memory, [0] * 0x400
    put = lambda at, value: stack.__setitem__(at // 8 - 1, value)
    put(0xD0, VTABLE)
    put(0x1390, NONE)
    if text is not None:
        mem.put_bytes(TEXT, text)
        put(0x1390, len(text)), put(0x1398, TEXT), put(0x13A0, len(text))
    seen = []

    def drop(m):                                     # the frame's output, right after the halt is built
        seen.append(struct.unpack("<3Q", mem.bytes_at(m.regs[X.RDI] - 0xE8 + 0x230, 24)))
        raise V.Stop
    m.slot(VTABLE + 0x20, drop)
    mem.write(VTABLE + 0x20, 8, mem.statics[VTABLE + 0x20])
    try:
        m.run(HALT, {X.R14: status, X.R12: 0, X.RBX: 0, X.RBP: 0, X.R13: 0, X.R15: 0}, stack)
    except V.Stop:
        pass
    require(len(seen) == 1, "halt reason")
    return seen[0]


def call_message(img, reason, text):
    """The JSON-RPC error of eth_call for a halt reason."""
    m = V.machine(img)
    S.table(m)
    seen, stack = [], [0] * 0x200
    stack[0xB0 // 8 - 1] = reason[2]

    def converter(m):
        seen.append(m.memory.bytes_at(m.regs[X.RSI], 0x60))
        raise V.Stop
    m.slot(S.CONVERT_SLOT, converter)
    try:
        m.run(S.POLL, {X.R14: G.HALT, X.R15: reason[0], X.RDI: reason[1], X.R12: 0, X.R13: 0, X.RBP: 0,
                       X.RBX: H + 0x4C000}, stack)
    except V.Stop:
        pass
    require(len(seen) == 1, "one record")
    return converted(img, seen[0], text)


def estimate_message(img, reason, text):
    """The JSON-RPC error of eth_estimateGas for a halt reason at every limit."""
    plain, record = V.machine, []

    def watched(img, patches=None):
        m = plain(img, patches)
        run = m.run

        def start(va, regs):
            execute = m.calls[0x2962AA0]

            def halted(m):
                out = m.regs[X.RDI]
                execute(m)
                m.memory.put_bytes(out + 0x20, struct.pack("<3Q", *reason))
            m.calls[0x2962AA0] = halted
            return run(va, regs)
        m.run = start
        return m
    V.machine = watched
    try:
        G.search(img, lambda gas: ("halt", gas, 0, 0), cap=43_000, record=record)
    finally:
        V.machine = plain
    return converted(img, record[0], text)


def converted(img, record, text):
    """S.convert with the text at its address: the converter owns the string."""
    plain = V.machine

    def with_text(img, patches=None):
        m = plain(img, patches)
        m.memory.put_bytes(TEXT, text or b"-")
        return m
    V.machine = with_text
    try:
        return S.convert(img, record)
    finally:
        V.machine = plain


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# refused inputs: address, label, context text"]
    rows, texts = [], set()
    for last, data, label in cases():
        status, text = route(img, last, data)
        require(status == FAILED and text, f"{last} {label}")
        texts.add(text)
        rows.append([f"{last:#04x}", label, text.decode(), data.hex() or "-"])
        lines.append("\t".join(rows[-1][:3]))
    lines.append(f"{len(rows)} inputs, {len(texts)} texts (vectors.tsv)")

    lines.append("# message by context text: reason words after the driver, code, message")
    for text in [None, b"Invalid token", *sorted(texts)]:
        reason = halt(img, FAILED, text)
        require(reason[0] == (NONE | 9 if text is None else len(text)), "reason")
        a, b = call_message(img, reason, text), estimate_message(img, reason, text)
        require(a == b, "both methods agree")
        lines.append(f"{text and text.decode()}: {a[0]} {a[1]} data {a[2]}")
    lines.append(f"status 0x23 with a context text: reason {halt(img, 0x23, b'x')[0]:#x}")

    lines.append("# routes that leave the context text alone")
    refused = word(1, 1)
    lines.append(f"0x06 called from a contract (depth 2): {route(img, 6, refused, depth=2)}")
    lines.append(f"0x06 out of gas: {route(img, 6, refused, gas=149)}")
    for last, data in ((6, refused), (7, refused), (8, b"\1"), (9, b""), (5, b"\xff" * 96), (10, b"")):
        lines.append(f"{last:#04x} with the scaled gas flag: {route(img, last, data, scaled=1)}")
    lines.append(f"0x0b with the scaled gas flag: {route(img, 11, b'', scaled=1)}")
    state = dict(height=7, tokens=1, spot=None, free=None, pending=None, stakes=[], withdrawable=0)
    lines.append(f"0x0801 with a token that does not exist: {route(img, 0x801, word(0, 9), state=state)}")
    lines.append(f"0x0801 with a short input: {route(img, 0x801, b'', state=state)}")

    lines.append("# controls")
    base = route(img, 6, refused)
    for label, patches, probe in (
        ("depth test 1 -> 2", {0x2A6AEFE: 2}, lambda p: route(img, 6, refused, patches=p) == base),
        ("length of the text of 0x06 0x2f -> 0x2e", {0x2A6B52B + 2: 0x2E}, lambda p: route(img, 6, refused, patches=p) == base),
        ("driver status 0x31 -> 0x32", {0x2966517: 0x32}, lambda p: halt(img, FAILED, b"x", p)[0] == 1),
    ):
        require(probe(None) and not probe(patches), f"control {label}")
        lines.append(f"control {label}: rejected")
    head = "\t".join(("address", "label", "text", "input"))
    (HERE / "vectors.tsv").write_text("\n".join([head] + ["\t".join(r) for r in rows]) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
