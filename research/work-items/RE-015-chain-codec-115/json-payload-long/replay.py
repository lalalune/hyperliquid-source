"""RE-015 #115 long decimal handoffs, including positioned failures."""
import importlib.util
import math
import struct
from collections import Counter
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "finite", Path(__file__).resolve().parents[1]/"json-payload-finite/replay.py")
finite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(finite)
i, ref, body = finite.i, finite.ref, finite.body
slots = {0x64e1340: 0x5c51b90, 0x64e1338: 0x5c52460}
rel = i.image.relative_addends(set(slots))
print("RELATIVE", rel)
assert all(rel[k][1] == v for k, v in slots.items())
whole, tail, dot, exp, peek = map(body, (*slots.values(), 0x5c50e60, 0x5c515f0, 0x5c50df0))
assert whole[0x5c51be7].disp == whole[0x5c51c07].disp == tail[0x5c5248f].disp == 40
assert whole[0x5c51c0e].operands[1].imm == 2
assert whole[0x5c51c28].operands[1].imm == ord(".")
assert whole[0x5c51d26].operands[0].imm == 0x5c50e60
assert dot[0x5c51084].op_str == "r8d, r14d" and ref(dot[0x5c510a4]) == 0x64e1338
assert dot[0x5c51072].operands[0].imm == 0x5c50df0 and peek[0x5c50e16].operands[0].imm == 0x5c56920
assert all(op.operands[0].imm == 0x5c515f0 for op in
           (whole[0x5c51c46], tail[0x5c524b5], dot[0x5c50f6c]))
assert all(ref(op) == 0x64e1330 for op in
           (whole[0x5c51cbe], tail[0x5c5252a], exp[0x5c5177e]))
assert exp[0x5c51701].mnemonic == "cmovo" and ref(exp[0x5c51841]) == 0x64e1348
eof, bad, overflow = (exp[x].operands[1].imm for x in (0x5c517dc, 0x5c51847, 0x5c51805))
assert eof == dot[0x5c5104e].operands[1].imm
assert bad == dot[0x5c51059].operands[1].imm
assert overflow == whole[0x5c51d30].operands[1].imm == tail[0x5c52589].operands[1].imm
for site in i.syntax.sites:
    n, f = i.scan(site)
    assert ref(n[0xed]) == 0x64e1340 and ref(f[0x2e5]) == 0x64e1338
    bound = (n[0x72].operands[1].imm+1)*10+n[0xdf].operands[1].imm
    assert bound == 2**64-1 and dot[0x5c50eee].operands[1].imm == bound % 10


def samples():
    yield b"18446744073709553669", float(1844674407370955366)*10
    # Independent decimal string cutoff, without checked arithmetic.
    for prefix in [str(bound-1), str(bound), str(bound+1), "18446744073709553669",
                   "99999999999999999999", "10000000000000000000"]:
        for extra in (1, 2, 3, 17, 290, 291, 330, 700):
            raw = prefix+"9"*extra
            size = 20 if int(raw[:20]) <= bound else 19
            for split in (0, 1, 17, 19, 20, len(raw)-1, len(raw)):
                a, b = raw[:split], raw[split:]
                stem = (a or "0")+("."+b if b else "")
                for power in (None, -split, 19-split, 308-split, 309-split, -323-split):
                    token = stem if power is None else f"{stem}E{power:+}"
                    scale = split-size+(power or 0)
                    x = float(raw[:size])
                    while scale < -308:
                        x /= finite.powers[308]
                        scale += 308
                    if scale > 308:
                        x = math.inf
                    elif scale < 0:
                        x /= finite.powers[-scale]
                    else:
                        x *= finite.powers[scale]
                    for sign in ("", "-"):
                        yield (sign+token).encode(), -x if sign else x
    for x in (6, 7, 8, 9):
        for y in range(10):
            stem = str(bound//10)+str(x)+"."+str(y)
            retained = float(bound//10)*10 if y > 5 else float(bound//10*10+y)
            yield stem.encode(), retained
    for t in (b"18446744073709551616", b"1.8446744073709551616"):
        yield b"-"+t+b"e-214748364899", -0.0


def errors():
    for stem in (b"18446744073709551616", b"-9999999999999999999999999"):
        yield stem+b".", len(stem)+1, eof, False
        for k in range(256):
            if not 48 <= k <= 57:
                yield stem+b"."+bytes([k]), len(stem)+1, bad, True
    for stem in (b"18446744073709551616", b"-9999999999999999999999999.123",
                 b"0.18446744073709551616"):
        for e in (b"e", b"E+", b"e-"):
            yield stem+e, len(stem+e), eof, False
            yield stem+e+b"\n!", len(stem+e)+1, bad, False
        yield stem+b"E2147483648999", len(stem)+11, overflow, False


ok, failures = [], list(errors())
for text, value in samples():
    if math.isfinite(value):
        ok.append((text, value))
    else:
        failures.append((text, len(text), overflow, False))
example = b"18446744073709553669"
assert float(example) != float(example[:-1])*10
print("direct decimal control", example, float(example), float(example[:-1])*10)
finite.compare(ok, i.syntax.sites)
data, counts = bytearray(), Counter()
for offset, head in i.heads():
    for token, length, code, look in failures:
        text = head+token
        cursor = len(head)+length
        line, col = i.syntax.position(text[:cursor+look])
        data.extend(struct.pack("<8H", len(text), offset, 2, cursor, 4, code, line, col)+text)
        counts[code] += 1
i.compare("work/chain-syntax", data, counts, (6, 10, 12, 14))
