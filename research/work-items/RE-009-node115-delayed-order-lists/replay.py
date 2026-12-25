"""Read the three delayed-action projections sharing a 56-byte item."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-string-fields" / "replay.py"))
B, A, X, P, SHA = C["B"], C["A"], C["X"], C["P"], C["SHA"]
TAGS = (2, 12, 14)
DESCS = (0x647A088, 0x647A0B0, 0x647A290, 0x64847C0, 0x6484798, 0x648D088,
         0x648D0B0, 0x648E738, 0x6484808, 0x648E7D8)
EXTRA = {0x3D67B70, 0x41AED60, 0x141BA80, 0x1419C90, 0x41C70D0}


def words(*args):
    return struct.pack("<" + "Q"*len(args), *args)


def sample(tag, size, seed, ptr):
    def raw(count, salt):
        return bytearray((17*i + salt + seed*11) % 256 for i in range(count))

    def order(salt):
        data = raw(56, salt)
        index = (seed + salt) % 7
        data[9] = index if index < 2 else 2
        if index >= 2:
            data[0] = index-2
        data[36] = (seed + salt) % 2
        return data

    def prefix(i):
        data = raw(24, i)
        data[0] = (i + seed) % 2
        return data

    b = raw(size, tag)
    parts = []
    n = (0, 1, 2, 3)[seed % 4]
    if tag == 12:
        b[:24] = prefix(0)
        b[24:80] = order(0)
    else:
        items = b"".join((prefix(i) if tag == 2 else b"") + order(i) for i in range(n))
        b[:24] = words(n, ptr, n)
        if items:
            parts.append((ptr, items))
        if tag == 14:
            b[80:84] = struct.pack("<I", seed % 4)
            if seed % 3 == 0:
                b[24:32] = words(1 << 63)
            else:
                m = (seed // 3) % 3
                b[24:48] = words(m, ptr+0x100, m)
                if m:
                    parts.append((ptr+0x100, bytes(raw(m*32, 100))))
    return words(tag+134) + b, parts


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
              ((0x3D1E7F0, 80), (0x3D1DA80, 56), (0x43070D0, 16),
               (0x37B9710, 56), (0x37166A0, 32))}
    for tag in TAGS:
        index, off, desc = A["dispatch"](col, tag + 134)
        assert (index, off) == (tag, 8)
        visit, create = rel[desc+24], rel[desc+32]
        methods.update((visit, create))
        size = col.m.memory.read(desc+8, 8)
        records[str(tag)] = [size, hex(visit), lists(visit, size)]
        ids = []
        for seed in range(16):
            i = len(samples)
            samples.append(sample(tag, size, seed, P.STRINGS + i*0x200))
            entries.append(tag)
            ids.append(i)
            groups.append([i])
        groups.extend([ids[k:k+4][::-1] for k in range(0, 16, 4)])
    groups.extend([[1, 16, 33], [47, 13, 17, 32]])
    allowed = methods | set(P.REAL)
    for ids in groups:
        # The mixed cases exhaust the default 1 MiB arena. There are
        # no synthetic tree pages here. Reuse the spare checked heap
        # space for collector allocations and restore the boundary.
        end = P.E.NODES
        try:
            P.E.NODES = X.HEAP_BASE + X.HEAP_SIZE
            tree, digest = C["run"](col, allowed, [samples[i] for i in ids])
        finally:
            P.E.NODES = end
        tags = [entries[i] for i in ids]
        assert tree[92] == b"".join(words(k) for k in tags)
        if len(ids) == 1:
            i, = ids
            seed = i % 16
            tag, = tags
            if tag == 12:
                assert tree[12][0][2] == words(seed % 2)
                data = tree[12][1]
                assert data[5][2] == words(int(seed % 7 < 2))
                assert data[6][1] == words(seed % 2)
            if tag == 14:
                assert tree[14][1][1] == words(seed % 4)
                assert tree[14][2][1] == words(int(seed % 3 != 0))
            if tag != 12:
                assert tree[tag][0][1] == words(seed % 4)
        cases[",".join(map(str, ids))] = digest
    assert methods <= col.m.seen, [hex(a) for a in methods-col.m.seen]
    return dict(sha256=SHA, records=records, nested=nested, bodies=B["hashes"](image, col, methods),
                samples=C["serialize"](samples), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text() == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["records"]), "actions,",
          len(doc["cases"]), "shared record cases")
