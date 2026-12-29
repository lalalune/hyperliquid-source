"""Offline replay of the eighteen action 68 arms, their maps, and both deeper tables."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
U = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-sixteen-arms" / "replay.py"))
X, P, A, B, C, SHA = (U[k] for k in ("X", "P", "A", "B", "C", "SHA"))
words, HIGH = U["words"], U["HIGH"]
R = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-order-lists" / "replay.py"))
A["MAPS"][:] = [
    (0x3C67A00, 0x37C3FE0, 48, 24, 0x6476D28, 0x6475BF0),
    (0x3C5FA70, 0x37CBA50, 32, 24, 0x6476D28, 0x6477908),
    (0x3C52480, 0x37CD530, 40, 24, 0x6476D28, 0x6476FA8),
    (0x3C59CB0, 0x37C50E0, 32, 24, 0x6476D28, 0x6477520),
    (0x3C4EFF0, 0x37CAD30, 56, 24, 0x6476D28, 0x6476D50),
]
DESCS = (0x648EA30, 0x648EAA8, 0x648E538, 0x648EDC8, 0x6479FC0, 0x6479F20,
         0x647A5B0, 0x647A2B8, 0x647A3F8, 0x647A1A0, 0x647A218, 0x648DA88, 0x6488138,
         0x6473FF8, 0x6476D28, 0x6475BF0, 0x6477908, 0x6476FA8, 0x6477520, 0x6476D50)
EXTRA = {0x3D67350, 0x3D6B0E0, 0x3D69220, 0x3D69F20, 0x3D686C0, 0x3D68B90, 0x41AE280,
         0x41AED60, 0x41C70D0, 0x141A8C0, 0x141B470, 0x141B700, 0x141BA80, 0x1419C90}
EXTRA.update(a for row in A["MAPS"] for a in row[:2])


def sample(index, sub, mode, ptr):
    parts = []
    seed = (0, 1, 1, 2)[mode]
    tree = mode == 2

    def store(data):
        address = ptr + sum((len(d)+7)//8*8 for _, d in parts)
        if data:
            assert address+len(data) <= ptr+0xB00
            parts.append((address, bytes(data)))
        return address

    def text(n):
        raw = bytes([index, seed, n, 0]) if seed or n % 2 else b""
        return words(len(raw), store(raw), len(raw))

    def vector(values):
        return words(len(values), store(b"".join(values)), len(values))

    def option(n):
        return words(n % 2, 0x1234+n)

    def mapping(kind, salt):
        if not seed:
            return bytes(32)
        _, _, width, _, _, _ = A["MAPS"][kind]
        key_at, value_at, value_size, count_at, size = (
            (8, 272, 24, 538, 544), (8, 272, 4, 318, 320), (184, 0, 16, 450, 456),
            (8, 276, 1, 274, 288), (360, 0, 32, 626, 632))[kind]
        count = 3 if mode == 3 else 2
        cap = count+1
        data = bytearray(size if tree else cap*width)
        if tree:
            struct.pack_into("<H", data, count_at, count)
        for i in range(count):
            key = text(salt+i)
            value = (lambda: text(60+salt+i), lambda: bytes([4+i])*4, lambda: option(i),
                     lambda: bytes([i]), lambda: text(60+salt+i) + words(8+i))[kind]()
            k = key_at+i*24 if tree else ((i+count) % cap)*width
            v = value_at+i*value_size if tree else k+24
            data[k:k+24], data[v:v+value_size] = key, value
        return words(HIGH if tree else cap, store(data), 0 if tree else count, count)

    def optional_group():
        if not seed:
            return words(HIGH)+bytes(48)
        return text(7)+words(41+seed)+bytes([seed % 2])+bytes([3+seed])*20+bytes([seed+5, 7, 8])

    def inner():
        if sub == 7:
            return words(HIGH+7)+mapping(0, 4)
        b = words(HIGH+sub)
        if sub < 3:
            b += bytes([seed+3])
        elif sub == 3:
            b += vector([words(i+4, 100+i) for i in range(seed)])+bytes([seed])
        elif sub == 4:
            b += words(HIGH) if not mode else vector([struct.pack("<I", i+7) for i in range(seed-1)])
        elif sub == 5:
            raw, stored = R["sample"](14, 88, mode, ptr+0x800)
            parts.extend(stored)
            b = raw[8:]
        elif sub == 6:
            b += text(6)+bytes([seed])*20
        return b.ljust(88, b"\x45")+bytes([25+seed])*20

    b = bytearray((19*i+index+seed*11) % 256 for i in range(160))
    b[0] = index
    if index in (0, 1):
        b[8:64] = optional_group()
        b[64:120] = text(10)+text(11)+struct.pack("<I", 402+seed)+bytes([seed, 4, 7, 8])
        b[120:144] = text(12)
        b[144:160] = option(seed)
    elif index == 2:
        b[8:40], b[40:72], b[72:96] = mapping(0, 3), mapping(0, 10), text(20)
        b[96:120] = vector([mapping(0, 30+4*i) for i in range(seed)])
    elif index in (3, 14):
        b[8:32] = text(1)
    elif index == 4:
        b[8:32], b[32:56] = text(1), text(2)
        b[56:80] = vector([words(17+i, 31+i) for i in range(seed)])
    elif index == 5:
        b[24:48] = text(1)
    elif index in (6, 7, 8, 9, 10, 12, 13):
        b[8:40] = mapping({6: 1, 7: 2, 12: 3, 13: 4}.get(index, 0), 11)
    elif index == 11:
        n = 23 if mode == 3 else seed
        b[8:32] = text(4)
        b[32:56] = vector([bytes([seed+i, i])+bytes([i+3])*20 for i in range(n)])
    elif index == 15:
        b[8:32] = text(3) if mode else words(HIGH, 5, 19)
        b[32:56], b[56:80], b[80:104] = text(4), text(5), text(6)
        b[104:128] = vector([text(9+i) for i in range(seed)])
    elif index == 16:
        b[8:32], b[32:56] = text(7), text(8)
        b[56:112] = optional_group() if mode else text(9)+bytes(32)
    else:
        assert index == 17
        b[120:144] = text(1)
        b[8:120] = inner().ljust(112, b"\x55")
    return words(134+68)+b, parts


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"]} | EXTRA | (R["EXTRA"]-{0x3D67B70})
    for d in DESCS+tuple(d for d in R["DESCS"] if d != 0x647A088):
        methods.update((rel[d+24], rel[d+32]))
    k, at, d = A["dispatch"](col, 134+68)
    assert (k, at, rel[d+24]) == (68, 8, 0x37BAC60)
    methods.update((rel[d+24], rel[d+32]))
    nested = {hex(fn): U["lists"](col, methods, rel, fn, size) for fn, size in
              ((0x472EB60, 56), (0x4732150, 56), (0x37BA9F0, 56), (0x4734B90, 22),
               (0x35C3F90, 32), (0x3D25D10, 32), (0x37168C0, 88), (0x459CEE0, 48),
               (0x459C760, 16), (0x3D1DF20, 16), (0x3D1DA80, 56), (0x43070D0, 16),
               (0x37B9710, 56), (0x37166A0, 32))}
    primary, middle, inner = {}, {}, {}
    samples, keys, cases, groups = [], [], {}, []
    for arm in range(25):
        index, sub = min(arm, 17), max(arm-17, 0)
        batch = []
        for mode in range(4):
            i = len(samples)
            data, fill = sample(index, sub, mode, P.STRINGS+0xB00*i)
            a = U["sparse"](col, methods, 0x37BAC60, data[8:], 38)
            assert a[-1][1] == index and a == primary.setdefault(index, a)
            if index == 17:
                b = U["sparse"](col, methods, 0x37BD740, data[16:], 3)
                tag = int(sub == 7)
                assert b[-1][1] == tag and b == middle.setdefault(tag, b)
                if not tag:
                    c = U["sparse"](col, methods, 0x37BDFE0, data[16:], 8)
                    assert c[-1][1] == sub and c == inner.setdefault(sub, c)
            batch.append(i)
            samples.append((data, fill))
            keys.append((index, sub))
            groups.append([i])
        groups.append(batch[::-1])
    for table, last in ((primary, 38), (middle, 3), (inner, 8)):
        assert [v[0] for k in sorted(table) for v in table[k][:-1]] == list(range(last))
    groups.extend([[1, 6, 8, 3], [69, 87, 89, 82], [97, 90, 99], [63, 45, 67]])
    for ids in groups:
        tree, digest = U["run"](col, methods, [samples[i] for i in ids])
        assert tree[92] == words(68)*len(ids)
        assert tree[68][38] == words(*(keys[i][0] for i in ids))
        subs = [keys[i][1] for i in ids if keys[i][0] == 17]
        if subs:
            assert tree[68][37][3] == words(*(int(k == 7) for k in subs))
            if any(k < 7 for k in subs):
                assert tree[68][37][1][8] == words(*(k for k in subs if k < 7))
        if ids == [47]:
            choice = tree[68][24][0][0]
            assert choice[0][0] == words(*range(8))
            assert choice[1] == words(*([15]*8+list(range(15))))
        cases[",".join(map(str, ids))] = digest
    for arm in (2, 6, 7, 8, 9, 10, 12, 13, 24):
        assert cases[str(4*arm+1)] == cases[str(4*arm+2)]
    assert methods <= col.m.seen, [hex(a) for a in methods-col.m.seen]
    return dict(sha256=SHA, primary=primary, middle=middle, inner=inner, nested=nested,
                bodies=B["hashes"](image, col, methods), layouts=A["layouts"](image),
                samples=C["serialize"](samples), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["cases"]), "cases, 1200 rings, 20 trees")
