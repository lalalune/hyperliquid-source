"""Offline slot 41 projection of stored signatures and sets of 48-byte records."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-string-fields" / "replay.py"))
B, A, X, P, SHA = C["B"], C["A"], C["X"], C["P"], C["SHA"]
B["RUNNERS"][0x14BBF10] = 3
OFFSETS = {16: 96, 30: 32, 41: 16, 46: None, 86: 40, 87: 40}


def tree_at(place, count, seed):
    """Construct empty, single-level and two-level native 48-byte key sets."""
    records = [bytes((seed + 17*i + k) % 256 for k in range(48)) for i in range(count)]
    if count == 0:
        return bytes(24), [], records

    def page(parent, edge, rows, children=()):
        data = bytearray(0x220 + (12*8 if children else 0))
        struct.pack_into("<Q", data, 0x210, parent)
        for i, row in enumerate(rows):
            data[i*48:(i+1)*48] = row
        struct.pack_into("<HH", data, 0x218, edge, len(rows))
        for i, ptr in enumerate(children):
            struct.pack_into("<Q", data, 0x220+i*8, ptr)
        return bytes(data)

    if count <= 11:
        pages = [(place, page(0, 0, records))]
    else:
        assert count == 13
        left, right = place + 0x300, place + 0x600
        pages = [(place, page(0, 0, records[6:7], (left, right))),
                 (left, page(place, 0, records[:6])), (right, page(place, 1, records[7:]))]
    return struct.pack("<QQQ", place, int(count > 11), count), pages, records


def sample(tag, size, seed, number):
    data = bytearray((seed*31+i*17 + tag) % 256 for i in range(size))
    parts, keys = [], []
    if tag in (30, 46):
        header, parts, keys = tree_at(P.STRINGS+0x900*number, (0, 1, 3, 11, 13)[seed], seed)
        data[:24] = header
    return (struct.pack("<Q", 134 + tag) + data, parts), keys


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"], 0x141BB50, 0x41C70D0, 0x3B69DB0, 0x459C820}
    records, samples, keys, cases, groups, entries = {}, [], [], {}, [], []
    nested = {}

    def lists(visit, width):
        runner, fields = B["columns"](col, visit, width, rel)
        methods.update((visit, runner))
        for _, _, _, fn, init in fields:
            methods.update((int(fn, 16), int(init, 16)))
        return [hex(runner), fields]

    for visit, size in ((0x153E250, 72), (0x459C9B0, 32), (0x3B69E10, 48)):
        nested[hex(visit)] = lists(visit, size)
    for tag in OFFSETS:
        index, off, desc = A["dispatch"](col, tag+134)
        assert (index, off) == (tag, 8)
        visit, create = rel[desc+24], rel[desc+32]
        methods.update((visit, create))
        size = col.m.memory.read(desc+8, 8)
        call = ["0x459c820", "0x459c9b0"] if tag == 46 else lists(visit, size)
        records[str(tag)] = [size, hex(visit), call]
        ids = []
        for seed in range(5):
            i = len(samples)
            pair, rows = sample(tag, size, seed, i)
            samples.append(pair)
            keys.append(rows)
            ids.append(i)
            entries.append(tag)
            groups.append([i])
        groups.append(ids[::-1])
    groups.extend([[2, 13, 5], [26, 24, 29, 12], [17, 6, 16, 7]])
    allowed = methods | set(P.REAL)
    for ids in groups:
        tree, digest = C["run"](col, allowed, [samples[i] for i in ids])
        tags = [entries[i] for i in ids]
        assert tree[92] == b"".join(struct.pack("<Q", k) for k in tags)
        for tag in set(tags):
            selected = [i for i in ids if entries[i] == tag]
            if tag in (30, 46):
                branch = tree[tag][0][0]
                rows = [r for i in selected for r in keys[i]]
                assert branch[1] == b"".join(struct.pack("<Q", len(keys[i])) for i in selected)
                if rows:
                    assert branch[0] == [b"".join(r[a:b] for r in rows)
                                         for a, b in ((0, 8), (8, 28), (28, 48))]
                else:
                    assert branch[0] is None
            if tag != 46:
                at = OFFSETS[tag] + 8
                raw = [samples[i][0][at:at+72] for i in selected]
                position = {16: 3, 30: 1, 41: 4, 86: 2, 87: 2}[tag]
                assert tree[tag][position] == [b"".join(b[p:q] for b in raw)
                                               for p, q in ((0, 32), (32, 64), (64, 65))]
        cases[",".join(map(str, ids))] = digest
    assert methods <= col.m.seen, [hex(a) for a in methods - col.m.seen]
    return dict(sha256=SHA, records=records, nested=nested, bodies=B["hashes"](image, col, methods),
                samples=C["serialize"](samples), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["records"]), "actions,",
          len(doc["cases"]), "record cases")
