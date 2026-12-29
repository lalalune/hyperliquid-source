"""Offline comparison of nested optional buffers in delayed actions."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-string-fields" / "replay.py"))
B, A, X, P, SHA = C["B"], C["A"], C["X"], C["P"], C["SHA"]
TAGS = (24, 25, 36, 79, 89)
DESCS = (0x647A330, 0x647AE90, 0x648E828, 0x648E710, 0x6473E48, 0x6473F38,
         0x6473F10, 0x6473F60, 0x648F6A8, 0x648F658)
EXTRA = {0x41AEEA0, 0x41AF100, 0x3D69700, 0x41AE280, 0x41AED60}
HIGH = 1 << 63


def words(*args):
    return struct.pack("<" + "Q"*len(args), *args)


def sample(tag, width, seed, place):
    b = bytearray((tag + 19*i + seed*13) % 256 for i in range(width))
    parts = []

    def text(code, optional):
        if optional and code % 3 == 0:
            return words(HIGH, 0x55, 0x66)
        ptr = place + 0x500 + len(parts)*16
        value = b"" if code % 3 == 1 else bytes([tag, code, 0, len(parts)])
        if value:
            parts.append((ptr, value))
        return words(len(value), ptr, len(value))

    def mapping(at, code):
        if code == 0:
            b[at:at+32] = bytes(32)
            return
        ptr = place + (0x240 if at == 32 else 0)
        tree = code % 2 == 0
        n = 2
        raw = bytearray(0x220 if tree else 96)
        b[at:at+32] = words(HIGH, ptr, 0, n) if tree else words(n, ptr, 1, n)
        if tree:
            struct.pack_into("<H", raw, 0x21A, n)
        for i in range(n):
            k = 8+24*i if tree else 48*(1-i)
            v = 0x110+24*i if tree else k+24
            raw[k:k+24] = text(2+3*i, False)
            raw[v:v+24] = text(code+i+1, False)
        parts.append((ptr, bytes(raw)))

    if tag == 24:
        mapping(0, seed)
        mapping(32, (seed + 1) % 3)
        b[64:88] = text(seed, True)
        b[88:] = text(seed+1, True)
    elif tag == 25:
        mapping(24, seed)
        b[56:80] = text(seed, True)
        b[80:] = text(seed+1, True)
        raw = b"".join(text(seed+i, True) for i in range(2*(seed % 3)))
        ptr = place + 0x400
        if raw:
            parts.append((ptr, raw))
        b[:24] = words(seed % 3, ptr, seed % 3)
    elif tag == 36:
        if seed == 0:
            b[:8] = words(HIGH+1)
        else:
            b[:24] = text(seed-1, True)
            b[32:56] = text(seed+1, True)
    elif tag == 79:
        index = seed % 4
        if index < 3:
            b[:8] = words(HIGH+index)
            b[8:32] = text(seed+2, index == 1)
        else:
            b[:24] = text(seed+2, False)
    else:
        assert tag == 89
        b[:4] = struct.pack("<I", seed % 2)
        b[8:32] = text(seed, False)
        b[32:56] = text(seed+1, False)
        b[56:80] = text(seed+2, True)
    return words(134 + tag) + bytes(b), parts


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"]} | EXTRA
    records, samples, cases, groups, entries = {}, [], {}, [], []
    for d in DESCS:
        methods.update((rel[d+24], rel[d+32]))

    def lists(visit, width):
        runner, fields = B["columns"](col, visit, width, rel)
        methods.update((visit, runner))
        for _, _, _, fn, init in fields:
            methods.update((int(fn, 16), int(init, 16)))
        return [hex(runner), fields]

    nested = {hex(fn): lists(fn, size) for fn, size in
              ((0x3BCA950, 48), (0x3D25820, 56), (0x3D25890, 32), (0x3D1CF40, 24))}
    for tag in TAGS:
        index, off, desc = A["dispatch"](col, tag + 134)
        assert (index, off) == (tag, 8)
        visit, create = rel[desc+24], rel[desc+32]
        methods.update((visit, create))
        size = col.m.memory.read(desc+8, 8)
        call = lists(visit, size) if tag != 79 else ["0x41aeea0", "0x41af100"]
        records[str(tag)] = [size, hex(visit), call]
        ids = []
        for seed in range(10 if tag == 79 else 6):
            i = len(samples)
            samples.append(sample(tag, size, seed, P.STRINGS+0x700*i))
            entries.append(tag)
            ids.append(i)
            groups.append([i])
        groups.extend([ids[k:k+3][::-1] for k in range(0, len(ids)-1, 3)])
    groups.extend([[14, 22, 30], [29, 18, 25], [11, 2]])
    allowed = methods | set(P.REAL)
    for ids in groups:
        tree, digest = C["run"](col, allowed, [samples[i] for i in ids])
        tags = [entries[i] for i in ids]
        assert tree[92] == b"".join(words(k) for k in tags)
        if len(ids) == 1:
            i, = ids
            if tags[0] == 79:
                assert tree[79][9] == words((i-18) % 4)
            if tags[0] == 25 and i % 3:
                assert tree[25][0][0][1] == words(2)*(i % 3)
            if tags[0] == 89:
                assert tree[89][4][2] == words(i % 2)
        cases[",".join(map(str, ids))] = digest
    assert methods <= col.m.seen, [hex(a) for a in methods-col.m.seen]
    return dict(sha256=SHA, records=records, nested=nested, bodies=B["hashes"](image, col, methods),
                samples=C["serialize"](samples), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["records"]), "actions,",
          len(doc["cases"]), "optional buffer cases")
