"""Observe the shared table at 0x43d10f0 under both delayed action visitors."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
U = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-sixteen-arms" / "replay.py"))
X, P, A, B, C, SHA = (U[k] for k in ("X", "P", "A", "B", "C", "SHA"))
words, HIGH = U["words"], U["HIGH"]
A["MAPS"][:] = [
    (0x3C5A430, 0x37C50E0, 32, 24, 0x6477570, 0x64772C8),
    (0x3C5D4F0, 0x37C3FE0, 48, 24, 0x6477570, 0x64777A0),
]
DESCS = (0x647A268, 0x6479F20, 0x647A3D0, 0x647A2E0, 0x647A448, 0x64883B8, 0x6488048,
         0x6488138, 0x6473FF8, 0x64772C8, 0x6477570, 0x64777A0, 0x647AE40, 0x648E510)
EXTRA = {0x3D68EE0, 0x3D69D80, 0x3D693C0, 0x3D6A250, 0x3C5A430, 0x3C5D4F0,
         0x37C50E0, 0x37C3FE0, 0x41AE280, 0x41AED60, 0x41C70D0, 0x141A8C0}


def sample(tag, index, mode, ptr):
    parts = []
    seed = 1 if mode == 2 else mode
    tree = mode == 2

    def store(data):
        loc = ptr + sum((len(part)+7)//8*8 for _, part in parts)
        if data:
            assert loc+len(data) <= ptr+0x880
            parts.append((loc, bytes(data)))
        return loc

    def buf(data):
        return words(len(data), store(data), len(data))

    def text(n):
        return buf(bytes([index, seed, n, 0]) if seed or n % 2 else b"")

    def pair(n):
        return text(n) + text(n+1)

    def vector(values):
        return words(len(values), store(b"".join(values)), len(values))

    def mapping(ordinal, variant):
        if mode == 0:
            return bytes(32)
        count = 7 if ordinal and mode == 3 else 2
        cap = count + 1
        width = 32 if ordinal else 48
        pos, size = (0x114, 0x120) if ordinal else (0x110, 0x220)
        data = bytearray(size if tree else cap*width)
        if tree:
            struct.pack_into("<H", data, 0x112 if ordinal else 0x21a, count)
        for i in range(count):
            key = text(10*variant+i)
            value = bytes([i]) if ordinal else text(63+10*variant+i)
            k = 8+24*i if tree else width*((count+i) % cap)
            v = pos+i*len(value) if tree else k+24
            data[k:k+24], data[v:v+len(value)] = key, value
        return words(HIGH if tree else cap, store(data), 0 if tree else count, count)

    def member(n):
        return pair(n)+pair(n+2)+pair(n+4)+words(123+n)

    def members():
        if not mode:
            return bytes(24)
        data = bytearray(0x698)
        n = 2 if mode == 3 else 1
        for i in range(n):
            data[8+152*i:8+152*(i+1)] = member(20*i)
        struct.pack_into("<H", data, 0x692, n)
        return words(store(data), 0, n)

    def record(n):
        choice = (seed+n) % 3
        alt = [lambda: pair(40+n), lambda: words(HIGH),
               lambda: words(HIGH+1) + text(80+n)][choice]()
        return text(4+n) + pair(10+n) + mapping(True, n) + alt.ljust(48, b"\x7c")

    if index >= 13:
        arm = index-13
        extra = bytes([11+seed])*20
        payload = {
            0: lambda: text(1),
            1: lambda: bytes([seed])+extra,
            2: lambda: text(3)+extra,
            3: lambda: text(4)+bytes([seed]),
            4: lambda: text(5)+bytes([seed]),
            6: lambda: words(40+mode)+b"".join(bytes([i+seed])*20 for i in range(4))
        }[arm]()
        b = words(HIGH+index)+payload
    else:
        b = words(HIGH+index)
        if index in (0, 5):
            b += pair(0)+pair(2)+words(60+seed)
            if index == 5:
                b += words(65+seed)
        elif index == 1:
            b += pair(0)+pair(2)+vector([pair(i+4) for i in range(seed)])+words(61+seed)
        elif index == 2:
            b += member(4)
        elif index == 3:
            b += pair(1)+words(62+seed)+members()
        elif index in (4, 6):
            b += text(4)+words(63+seed)
        elif index == 7:
            b += record(0)
        elif index == 8:
            b = record(0)+vector([record(i+1) for i in range(min(seed, 2))])
        elif index in (9, 10):
            b += pair(2)+mapping(False, 3)
            if index == 10:
                b += vector([text(i+8)+mapping(False, 4+i) for i in range(seed)])
        elif index == 11:
            b += text(8)+mapping(False, 5)+words(67+seed)
        elif index == 12:
            n = 5 if mode == 3 else seed
            b += vector([bytes([seed+i, i])+bytes([i+2])*20 for i in range(n)])
        if tag == 90:
            b = text(90)+b
    return words(134+tag)+b, parts


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"]} | EXTRA
    for d in DESCS:
        methods.update((rel[d+24], rel[d+32]))
    for tag, visit in ((21, 0x459D000), (90, 0x45028A0)):
        k, at, d = A["dispatch"](col, 134+tag)
        assert (k, at, rel[d+24]) == (tag, 8, visit)
        methods.update((visit, rel[d+32]))
    nested = {hex(fn): U["lists"](col, methods, rel, fn, size) for fn, size in
              ((0x43DA210, 104), (0x43DC320, 128), (0x44FE750, 152), (0x45005E0, 80),
               (0x43CEE00, 152), (0x43D5AC0, 176), (0x43D8E10, 80), (0x442E0B0, 56),
               (0x3657CE0, 48), (0x4734C20, 22), (0x45028A0, 200))}
    outer, inner, samples, keys, cases, groups = {}, {}, [], [], {}, []
    for tag, end in ((21, 20), (90, 13)):
        for index in range(end):
            if index == 18:
                continue
            batch = []
            for mode in range(4):
                i = len(samples)
                data, fill = sample(tag, index, mode, P.STRINGS+0x880*i)
                if tag == 21:
                    arms = U["sparse"](col, methods, 0x459D000, data[8:].ljust(176, b"\0"), 15)
                    k = 5 if index < 13 else index-13
                    assert arms[-1][1] == k and arms == outer.setdefault(k, arms)
                if index < 13:
                    at = 8 if tag == 21 else 32
                    arms = U["sparse"](col, methods, 0x43D10F0, data[at:].ljust(176, b"\0"), 18)
                    assert arms[-1][1] == index and arms == inner.setdefault(index, arms)
                batch.append(i)
                samples.append((data, fill))
                keys.append((tag, index))
                groups.append([i])
            groups.append(batch[::-1])
    for table, last in ((outer, 15), (inner, 18)):
        assert [v[0] for k in sorted(table) for v in table[k][:-1]] == list(range(last))
    groups.extend([[0, 54, 4, 59, 3], [32, 33, 28, 35], [81, 17, 110, 119], [42, 37, 41, 46]])
    for ids in groups:
        tree, digest = U["run"](col, methods, [samples[i] for i in ids])
        assert tree[92] == words(*(keys[i][0] for i in ids))
        for tag in (21, 90):
            indices = [keys[i][1] for i in ids if keys[i][0] == tag]
            if tag == 21 and indices:
                assert tree[21][15] == words(*(5 if k < 13 else k-13 for k in indices))
            shared = [k for k in indices if k < 13]
            if shared:
                assert tree[tag][9 if tag == 21 else 1][18] == words(*shared)
        cases[",".join(map(str, ids))] = digest
    for i, (tag, k) in enumerate(keys):
        if i % 4 == 1 and k in (7, 8, 9, 10, 11):
            assert cases[str(i)] == cases[str(i+1)]
    assert methods <= col.m.seen, [hex(a) for a in methods-col.m.seen]
    return dict(sha256=SHA, outer=outer, inner=inner, nested=nested, bodies=B["hashes"](image, col, methods),
                layouts=A["layouts"](image), samples=C["serialize"](samples), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text() == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["cases"]), "cases, 480 rings, eight trees")
