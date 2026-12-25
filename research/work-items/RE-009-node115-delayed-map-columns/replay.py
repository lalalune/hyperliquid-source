"""Replay two vector visitors, two map visitors and two native sets for slot 41."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-string-fields" / "replay.py"))
B, A, X, P, SHA = C["B"], C["A"], C["X"], C["P"], C["SHA"]
B["RUNNERS"][0x14BBF10] = 3
HIGH = 1 << 63
A["MAPS"][:] = [
    (0x3C6AE80, 0x37C5530, 104, 32, 0x6477250, 0x6477B10),
    (0x3C6B600, 0x37C3960, 48, 24, 0x6476BC0, 0x6477FE8),
]
TAGS = (3, 4, 9, 10, 13)
DESCS = (0x648E3A8, 0x648E788, 0x647A1A0, 0x647A100, 0x648E3D0, 0x6477250, 0x6477B10, 0x6476BC0, 0x6477FE8, 0x6493BA0, 0x648F978)
EXTRA = {0x3D686C0, 0x3D68050, 0x141BA80, 0x3C6AE80, 0x3C6B600, 0x37C5530,
         0x37C3960, 0x450FFC0, 0x451D170, 0x45132F0, 0x41AED60, 0x141BB50}


def words(*values):
    return struct.pack("<" + "Q"*len(values), *values)


def keyset(address, width, seed, n):
    if not n:
        return bytes(24), []
    size, count = {4: (0x38, 0x36), 20: (0xE8, 0xE6)}[width]
    data = bytearray(size)
    for i in range(n):
        data[8+i*width:8+(i+1)*width] = bytes([seed+i])*width
    struct.pack_into("<H", data, count, n)
    return words(address, 0, n), [(address, bytes(data))]


def payload(tag, width, mode, slot):
    ptr = P.STRINGS + 0x600*slot
    seed = 1 if tag in (9, 10) and mode == 2 else mode
    raw = bytearray((11*seed + i*19 + tag) % 256 for i in range(width))
    parts = []
    if tag in (3, 4):
        size = 16 if tag == 3 else 20
        n = (0, 1, 2, 3, 8, 11)[mode]
        raw[:24] = words(n, ptr, n)
        if n:
            parts.append((ptr, bytes((i*7+mode) % 256 for i in range(size*n))))
    elif tag == 13:
        for k, size in enumerate((20, 4)):
            header, sub = keyset(ptr + 0x100*k, size, 17*k+mode, (0, 1, 2, 3, 8, 11)[mode])
            raw[24*k:24*(k+1)] = header
            parts += sub
    elif tag == 10 and mode >= 4:
        raw[:8] = words(HIGH + (1 if mode == 4 else 2))
    elif mode == 0:
        raw[:32] = bytes(32)
    else:
        sig = tag == 9
        n = 2
        # Put the same two logical rows in a wrapping ring and a tree.
        stride, at, key = (104, 32, 32) if sig else (48, 24, 20)
        kpos, vpos, count, size = (0, 360, 1154, 1160) if sig else (272, 8, 494, 496)
        as_tree = mode in (2, 5)
        data = bytearray(size if as_tree else stride*3)
        if as_tree:
            raw[:32] = words(HIGH, ptr, 0, n)
            struct.pack_into("<H", data, count, n)
        else:
            raw[:32] = words(3, ptr, 2, n)
        for i in range(n):
            pos = ((i+2) % 3)*stride
            k = kpos+i*key if as_tree else pos
            v = vpos+i*(stride-at) if as_tree else pos+at
            data[k:k+key] = bytes([21+i])*key
            if sig:
                value = bytes((j+10*i) % 256 for j in range(72))
            else:
                value, sub = keyset(ptr+0x300+0x100*i, 4, i+3, i+1 if mode != 3 else 0)
                parts += sub
            data[v:v+len(value)] = value
        parts.append((ptr, bytes(data)))
    return words(134 + tag) + bytes(raw), parts


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"]} | EXTRA
    records, samples, cases, groups, entries = {}, [], {}, [], []
    for desc in DESCS:
        methods.update((rel[desc+24], rel[desc+32]))

    def lists(visit, width):
        runner, fields = B["columns"](col, visit, width, rel)
        methods.update((visit, runner))
        for _, _, _, fn, init in fields:
            methods.update((int(fn, 16), int(init, 16)))
        return [hex(runner), fields]

    nested = {hex(fn): lists(fn, size) for fn, size in
              ((0x3D1DF20, 16), (0x471B780, 20), (0x153E250, 72))}
    for tag in TAGS:
        index, off, desc = A["dispatch"](col, tag+134)
        assert (index, off) == (tag, 8)
        visit, create = rel[desc+24], rel[desc+32]
        methods.update((visit, create))
        size = col.m.memory.read(desc+8, 8)
        records[str(tag)] = [size, hex(visit), lists(visit, size)]
        ids = []
        for mode in range(6):
            i = len(samples)
            samples.append(payload(tag, size, mode, i))
            entries.append(tag)
            ids.append(i)
            groups.append([i])
        groups.append(ids[::-1])
    groups.extend([[1, 11, 3], [25, 9, 19, 14]])
    allowed = methods | set(P.REAL)
    for ids in groups:
        tree, digest = C["run"](col, allowed, [samples[i] for i in ids])
        tags = [entries[i] for i in ids]
        assert tree[92] == b"".join(words(k) for k in tags)
        if len(ids) == 1:
            i, = ids
            tag = entries[i]
            if tag in (3, 4) and i % 6:
                stride, tail = (16, 8) if tag == 3 else (20, 16)
                b = samples[i][1][0][1]
                assert tree[tag][0][0] == [b"".join(b[j+p:j+q] for j in range(0, len(b), stride))
                                            for p, q in ((tail,tail+4), (0,tail))]
        cases[",".join(map(str, ids))] = digest
    assert cases["13"] == cases["14"] and cases["19"] == cases["20"]
    assert methods <= col.m.seen, [hex(a) for a in methods-col.m.seen]
    return dict(sha256=SHA, records=records, nested=nested, bodies=B["hashes"](image, col, methods),
                layouts=A["layouts"](image), samples=C["serialize"](samples), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text() == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["records"]), "actions,",
          len(doc["cases"]), "cases, 480 rings, eight trees")
