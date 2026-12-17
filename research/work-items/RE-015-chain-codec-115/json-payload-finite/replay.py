"""Compare #115 chain-unit float errors with the matched public formatter."""
import importlib.util
import math
import random
import struct
import subprocess
from collections import Counter
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("integer", root/"json-payload-integer/replay.py")
i = importlib.util.module_from_spec(spec)
spec.loader.exec_module(i)
body, ref = i.body, i.ref
bridge, ctor, display = map(body, (0x5c50d80, 0x5c54bd0, 0x5c55110))
assert bridge[0x5c50d8a].operands[0].imm == 0x5c50dac
assert bridge[0x5c50db7].operands[1].imm == display[0x5c5511a].operands[1].imm == 3
assert display[0x5c5516c].operands[0].imm == 0x5c551d0
edges = {0x64e1350: 0x5c50d80, ref(bridge[0x5c50dbe]): 0x5c54bd0,
         ref(ctor[0x5c54bf8]): 0x5c55110, ref(display[0x5c551db]): 0x5d0e4c0,
         0x64e1330: 0x945558, 0x64e1348: 0x5c525c0,
         0x6424418: 0x26a1760, 0x647f588: 0x38dbd40}
rel = i.image.relative_addends(set(edges))
print("RELATIVE", rel)
assert all(rel[k][1] == v for k, v in edges.items())
linked = (root.parent/"RE-002-node115-zmij-source-link/linked-code.bin").read_bytes()
assert len(linked) == 3226 and linked == b"".join(i.image.read(a, n) for a, n in (
    (0x5d0e0a0, 1050), (0x5d0e4c0, 945), (0x5d0e880, 603), (0x5d0eae0, 628)))
print("existing zmij linked bodies equal", len(linked))
body(0x5d0e4c0)
body(0x5c525c0)
fmt = i.template(display[0x5c5520b], b"{}")
powers = struct.unpack("<309d", i.read(0x945558, 309*8))
assert all(x == float(10**n) for n, x in enumerate(powers))


def cases():
    for n in [0, 2**63+1, 2**63+1024, 2**64-1]:
        yield b"-%d" % n, -float(n)
    for sign in (b"", b"-"):
        zero = -0.0 if sign else 0.0
        for t in (b"0e99999999999999", b"123.4E-214748364899", b"1.25e-2147483647"):
            yield sign+t, zero
        for zeros in (0, 4, 5, 307, 308, 323, 324, 620):
            x = 5.0
            for chunk in [308]*(zeros//308)+[zeros%308+1]:
                x /= powers[chunk]
            yield sign+b"0."+b"0"*zeros+b"5", -x if sign else x
    rng = random.Random(3909)
    for scale in range(-345, 309):
        for n in [0, 1, 5, 2**53+1, 2**64-1, rng.getrandbits(64)]:
            x = float(n)
            if scale < -308:
                x = (x/powers[308])/powers[-scale-308]
            elif scale < 0:
                x /= powers[-scale]
            else:
                x *= powers[scale]
            if math.isfinite(x):
                yield b"%de%d" % (n, scale), x
                yield b"-0.%dE%+d" % (n, scale+len(str(n))), -x
    for _ in range(3000):
        n = rng.randrange(1, 2**52)
        yield b"%d.25" % n, float(n*100+25)/powers[2]


def compare(fixtures, sites):
    raw = b"".join(struct.pack("<d", x) for _, x in fixtures)
    expected = subprocess.check_output(["work/chain-oracle"], input=raw).splitlines()
    data, counts = bytearray(), Counter()
    for site, unit in zip(sites, (0x26a1760, 0x38dbd40)):
        n, f = i.scan(site)
        assert f[0xa8].operands[1].imm % 2**64 == 2**63
        assert ref(f[0x21a]) == 0x64e1330 and f[0x284].mnemonic == "divsd"
        start = f[0x44].operands[0].imm
        e = {pc-start: op for pc, op in body(start).items()}
        assert ref(e[0x18e]) == 0x64e1330 and ref(e[0x251]) == 0x64e1348
        assert e[0x171].operands[1].imm == 308 and e[0x178].mnemonic == "divsd"
        assert struct.unpack("<d", i.read(ref(e[0x14a]), 8))[0] == powers[308]
        assert e[0x19f].mnemonic == "mulsd" and e[0x1e2].mnemonic == "divsd"
        assert i.read(ref(e[0x1c8]), 8) == struct.pack("<d", -0.0)
        pattern = i.template(ctor[0x5c54c18], fmt, i.fixed(body(unit), unit+11))
        for offset, head in i.heads():
            for (token, x), rendered in zip(fixtures, expected, strict=True):
                msg = pattern.replace(b"{}", rendered)
                text = head+token
                line, col = i.syntax.position(text)
                data.extend(struct.pack("<7H", len(text)+2, len(msg), offset,
                                        len(text), 0, line, col)+text+b"!}"+msg)
                counts["zero" if not x else "scientific" if b"e" in rendered else "fixed"] += 1
    i.compare("work/chain-key", data, counts, (6, 8, 10, 12, -1))


if __name__ == "__main__":
    compare(list(cases()), i.syntax.sites)
