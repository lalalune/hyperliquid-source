"""Static #115 fractional, exponent and range failure edges."""
import importlib.util
import struct
from collections import Counter
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "json-payload-integer/replay.py"
spec = importlib.util.spec_from_file_location("integer", path)
integer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(integer)
ref, body = integer.ref, integer.body

rel = integer.image.relative_addends({0x64e1330, 0x64e1348})
print("RELATIVE", rel)
table, overflow = (rel[x][1] for x in (0x64e1330, 0x64e1348))
factors = struct.unpack("<309d", integer.read(table, 309*8))
assert all(f == float(10**x) for x, f in enumerate(factors))
long = body(overflow)
assert long[overflow+8].mnemonic == "xor" and long[overflow+12].mnemonic == "or"
position = body(long[overflow+0x8a].operands[0].imm)
assert position[0x5c52686].operands[0].imm == 0x5c56920


def vectors(site):
    _, f = integer.scan(site)
    start = f[0x44].operands[0].imm
    assert start == f[0x191].operands[0].imm
    e = {pc-start: i for pc, i in body(start).items()}
    assert f[0x2a5].operands[0].imm == site[3]
    assert e[0x1fd].operands[0].imm == e[0x226].operands[0].imm == site[4]
    assert ref(e[0x251]) == 0x64e1348 and ref(e[0x18e]) == 0x64e1330
    assert e[0xa0].disp == e[0x67].disp == 40
    signs = [bytes([e[pc].operands[1].imm]) for pc in (0x38, 0x3e)]
    assert signs == [b"+", b"-"]
    for stem in (b"0", b"-12"):
        dot = stem+b"."
        yield dot, len(dot), f[0x15a].operands[1].imm, True
        for b in range(256):
            if not 48 <= b <= 57:
                yield dot+bytes([b])+b"}", len(dot), f[0x28e].operands[1].imm, True
        for letter in (b"e", b"E"):
            for fraction in (b"", b".125"):
                for sign in [b""]+signs:
                    lead = stem+fraction+letter+sign
                    yield lead, len(lead), e[0x1ec].operands[1].imm, False
                    for b in range(256):
                        if 48 <= b <= 57 or (not sign and bytes([b]) in signs):
                            continue
                        yield lead+bytes([b])+b"}", len(lead)+1, e[0x257].operands[1].imm, False
    code = e[0x215].operands[1].imm
    cutoff = e[0x13f].operands[1].imm
    assert cutoff == len(factors) and e[0x19f].mnemonic == "mulsd"
    # Binary search on the target factors, independent of Rust's decimal literals.
    for scale in range(288, cutoff):
        lo, hi = 0, 2**64
        while lo+1 < hi:
            mid = (lo+hi)//2
            if float(mid)*factors[scale] == float("inf"):
                hi = mid
            else:
                lo = mid
        print("scale", scale, "last finite", lo)
        for n in (lo-1, lo, hi, hi+1):
            if not 0 < n < 2**64:
                continue
            for token in (b"%de%d" % (n, scale), b"-0.%dE+%d" % (n, scale+len(str(n)))):
                yield token+b"!", len(token), code if n >= hi else None, False
    limit = 10*e[0xad].operands[1].imm+e[0xba].operands[1].imm
    assert limit == 2**31-1
    for x in (309, 310, limit-1, limit, limit+1, limit+2, 9999999999, 10000000000000):
        digits = b"000%d" % x
        for stem in (b"1e", b"-1.00E+", b"0e", b"1e-"):
            token = stem+digits
            stop = next((j for j in range(1, len(digits)+1) if int(digits[:j]) > limit), None)
            error = long[overflow+0x73].operands[1].imm if stop else code
            yield token+b"}", len(stem)+(stop or len(digits)), error if stem in (b"1e", b"-1.00E+") else None, False


data, counts = bytearray(), Counter()
for site in integer.syntax.sites:
    for token, used, code, peek in vectors(site):
        for offset, head in integer.heads():
            text = head+token
            cursor = len(head)+used
            line, col = integer.syntax.position(text[:cursor+peek])
            data.extend(struct.pack("<8H", len(text), offset, 2, cursor, 4 if code else 255,
                                    code or 0, line, col)+text)
            counts[code or 0] += 1
integer.compare("work/chain-syntax", data, counts, (6, 10, 12, 14))
