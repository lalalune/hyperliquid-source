from pathlib import Path
from struct import unpack_from
import sys

assert __debug__
b = Path(sys.argv[1]).read_bytes()
w = Path(sys.argv[2])

def relative(data, i, pc):
    return pc + unpack_from("<i", data, i)[0]

def fde(off):
    p = 0xca6ed8 + off
    assert p + 4 - unpack_from("<I", b, p+4)[0] == 0xca6ed8 + 0x39672c
    assert b[p+16] == 4
    start = relative(b, p+8, p+8)
    length = unpack_from("<I", b, p+12)[0]
    return start, length, relative(b, p+17, p+17)

def landing(off, site):
    start, size, p = fde(off)
    assert start <= site < start + size
    cursor = p
    def leb():
        nonlocal cursor
        n = shift = 0
        while True:
            v = b[cursor]
            cursor += 1
            n |= (v & 127) << shift
            if v < 128:
                return n
            shift += 7
    assert b[p] == 255 and b[p+1] in (155, 255)
    cursor += 2
    if b[p+1] == 155:
        leb()
    assert leb() == 1
    length = leb()
    end = cursor + length
    rows = []
    while cursor < end:
        a, n, pad, action = (leb() for _ in range(4))
        if start+a <= site < start+a+n:
            rows.append((start+a, n, start+pad, action))
    assert cursor == end and len(rows) == 1
    a, n, pad, action = rows[0]
    print("LSDA", hex(p), b[p:end].hex(), hex(site), hex(a), n, hex(pad), action)
    assert action == 0
    return pad

def direct(site):
    assert b[site-4096] == 232
    return relative(b, site-4095, site+5)

assert landing(0x4dbba8, 0x2b3cc08) == 0x2b3cc58
assert landing(0x4dbba8, 0x2b3cb6a) == 0x2b3cc13
assert landing(0x72da80, 0x5cf5467) == 0x5cf5564
assert b[0x63f0a50-4096:0x63f0a52-4096] == bytes.fromhex("ff25")
assert relative(b, 0x63f0a52-4096, 0x63f0a56) == 0x64ee178

for mode, off, site, call, pad in [
    ("value", 0x72d774, 0x5cf5467, 0x5cf33ee, 0x5cf3437),
    ("place", 0x4cf778, 0x2b3cc60, 0x2ab07c1, 0x2ab080a),
]:
    start, length, lsda = fde(off)
    assert direct(site) == start and landing(off, call) == pad
    d = w/mode/"a"
    source = (d/"code").read_bytes()
    exception = (d/"lsda").read_bytes()
    target = b[start-4096:start-4096+length]
    print(mode, hex(start), "target", target.hex(), "object", source.hex())
    fields = {}
    for line in (d/"rel").read_text(encoding="utf-8").splitlines():
        print(line)
        pos, kind, sym = line.split()
        dest = {
            ("R_X86_64_GOTPCREL", "_rjem_sdallocx"): 0x64df4a0,
            ("R_X86_64_PLT32", "_Unwind_Resume"): 0x63f0a50,
        }[kind, sym.removesuffix("-0x0000000000000004")]
        assert sym.endswith("-0x0000000000000004")
        fields[int(pos,16)] = dest
    assert list(fields.values()) == [0x64df4a0]*4 + [0x63f0a50]
    mask = {i+j for i in fields for j in range(4)}
    def check(code, table):
        assert len(source) == length == len(code)
        assert table == exception and len(table) == 16
        for i, dest in fields.items():
            assert source[i:i+4] == bytes(4)
            assert relative(code, i, start+i+4) == dest
        assert all(a == v or i in mask for i,(a,v) in enumerate(zip(source,code)))
    table = b[lsda:lsda+16]
    check(target, table)
    diff = [i for i,(a,v) in enumerate(zip(source,target)) if a != v]
    print(mode, "raw", length-len(diff), length, "diff", diff, "outside", length-len(mask), "LSDA", table.hex())
    for i in [0, *fields, length+6]:
        raw = bytearray(target+table)
        raw[i] ^= 1
        try:
            check(raw[:length], raw[length:])
        except AssertionError:
            print("rejected", mode, i)
        else:
            raise AssertionError(i)
