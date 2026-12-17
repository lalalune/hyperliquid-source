"""RE-015 #115 strict JSON Unicode path. Static values only."""
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "json-byte-escapes"))
import replay as reader

body, imm, rip = reader.body, reader.imm, reader.rip
u = body(imm(reader.esc[0x5c56105]))
assert imm(u[0x5c56130]) == imm(u[0x5c56229]) == 0x5c571d0
h = body(0x5c571d0)
wrap = body(imm(h[0x5c57266]))
assert any(i.op_str == "0x5c56920" for i in wrap.values())
slots = [rip(h[a]) for a in (0x5c57219, 0x5c57220)]
rels = reader.image.relative_addends(slots)
print("digit relocations", rels)


def data(va, n):
    raw = reader.image.read(va, n)
    print("data", hex(va), raw.hex())
    return raw


hi, lo = [struct.unpack("<256h", data(rels[s][1], 512)) for s in slots]
mask, bits = [int.from_bytes(data(rip(u[a]), 16)[:4], "little")
              for a in (0x5c5649d, 0x5c564a9)]
v = body(0x2690d70)
lengths = {imm(v[0x2690d73]), imm(v[0x2690d79])}
assert lengths == {5, 7} and imm(v[0x2690d7d]) == 0x2690ddc
full = reader.classify
# Bypass repeated visitor disassembly on the direct length rejection.
reader.classify = lambda buf: full(buf) if len(buf) in lengths else ("error", None)


def quartet(d, p):
    if len(d)-p <= imm(h[0x5c571e8]):
        return len(d), imm(h[0x5c5725b]), None
    a, b, c, e = d[p:p+4]
    ax = ((hi[a] | lo[b]) << imm(h[0x5c5723f])) | hi[c] | lo[e]
    return p+4, imm(h[0x5c57270]) if ax < 0 else 0, ax


def decode(d, p, out):
    p, err, x = quartet(d, p)
    if err:
        return p, err
    if x & imm(u[0x5c56150]) == imm(u[0x5c56155]):
        return p, imm(u[0x5c564c0])
    if (x + imm(u[0x5c56169])) & 65535 >= imm(u[0x5c56171]):
        for cmp, eof in [(0x5c561de, 0x5c562ba), (0x5c5620a, 0x5c562f4)]:
            if p == len(d):
                return p, imm(u[eof])
            p += 1
            if d[p-1] != imm(u[cmp]):
                return p, imm(u[0x5c56508])
        p, err, y = quartet(d, p)
        if err:
            return p, err
        if (y + u[0x5c5623f].disp) & 65535 <= imm(u[0x5c5624a]):
            return p, imm(u[0x5c564c0])
        upper = ((x+imm(u[0x5c56435])) & 65535) << imm(u[0x5c56440])
        lower = (y+u[0x5c56443].disp) & 65535
        scalar = upper + lower + imm(u[0x5c56456])
        packed = (scalar >> 18) | ((scalar >> 4) & 0xff00)
        packed |= ((upper | lower) << 10) & 0xff0000
        packed |= y << 24
        out.extend(((packed & mask) | bits).to_bytes(4, "little"))
    elif x < imm(u[0x5c5617f]):
        out.append(x)
    else:
        if x < imm(u[0x5c56367]):
            out.append((x >> 6) | imm(u[0x5c56379]))
        else:
            out.extend([(x >> 12) | imm(u[0x5c5654c]), ((x >> 6) & 63) | 128])
        out.append((x & 63) | 128)
    return p, 0


def unit(x):
    return b"\\u%04X" % x


cases = [b'"'+unit(x)+b'":' for x in range(65536)]
for i in range(1024):
    for j in range(1024):
        cases.append(b'"'+unit(0xd800+i)+unit(0xdc00+j)+b'":')
for name in (b"Local", b"Testnet", b"Mainnet", b"Sandbox"):
    for subset in range(1, 1 << len(name)):
        key = b"".join(unit(c) if subset >> i & 1 else bytes([c]) for i, c in enumerate(name))
        cases.append(b'"'+key+b'":')
for start in (b'"', b'"'+unit(0xd800)):
    for n in range(4):
        cases.append(start+b"\\u"+b"X00"[:n])
        for b in range(256):
            digits = bytearray(b"0aF0")
            digits[n] = b
            cases.append(start+b"\\u"+digits+b'":')
for suffix in (b"", b"\\", b"\\n", b"\n", b"\\\n", unit(0xdbff), unit(0xe000)):
    cases.append(b'"'+unit(0xdbff)+suffix)
reader.check(cases, decode)
