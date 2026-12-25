"""Observe the tagged fields of twelve more #115 delayed actions."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / "RE-009-node115-delayed-fixed-fields"
B = runpy.run_path(str(SOURCE / "replay.py"))
from itertools import product

A, X, P, SHA = B["A"], B["X"], B["P"], B["SHA"]

# Byte offset into payload, discriminant width, number of test alternatives.
SITES = {
    23: [(0, 1, 2)], 43: [(0, 1, 3), (1, 1, 3)],
    45: [(64, 1, 6)], 50: [(73, 1, 3)], 56: [(24, 1, 4), (0, 4, 2)],
    60: [(0, 1, 3)], 66: [(8, 1, 2)], 67: [(0, 8, 3)],
    71: [(68, 1, 2), (0, 4, 2), (16, 4, 2)],
    77: [(60, 1, 5)], 78: [(0, 1, 5)], 83: [(64, 1, 6)]
}
WRAPPERS = {23: (0x4512A50, 0x4512E70), 78: (0x3D1DBD0, 0x3BCCA10),
            83: (0x459C620, 0x459C680)}
EXTRA = {0x41C70D0, 0x41AF100, 0x15433D0, 0x15433C0, 0x3D5E950, 0x3D5E820,
         0x141AD30, 0x141B1E0, 0x141BB50, 0x3BCCA10}


def sample(tag, size, values, seed):
    b = bytearray((seed + i * 19 + tag) % 256 for i in range(size))
    for (at, width, _), value in zip(SITES[tag], values):
        b[at:at+width] = value.to_bytes(width, "little")
    if tag == 60:
        struct.pack_into("<III", b, 24, (1970 << 13) + (1 << 4), seed, 700 + seed)
    return struct.pack("<Q", tag + 134) + b


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"]} | EXTRA
    records, samples, cases, groups, entries = {}, [], {}, [], []
    # The same inner branch is visited directly in 45 and under another
    # branch in 83. Read both lists of five from their visitor addresses.
    nested = {}
    for visit, width in ((0x459C680, 96), (0x44E7F20, 64)):
        runner, fields = B["columns"](col, visit, width, rel)
        methods.update((visit, runner))
        for _, _, _, fn, init in fields:
            methods.update((int(fn, 16), int(init, 16)))
        nested[hex(visit)] = fields
    for tag, sites in SITES.items():
        index, off, desc = A["dispatch"](col, tag + 134)
        assert (index, off) == (tag, 8)
        visit, create = rel[desc+24], rel[desc+32]
        size = col.m.memory.read(desc + 8, 8)
        methods.update((visit, create))
        if tag in WRAPPERS:
            methods.update(WRAPPERS[tag])
            call = list(map(hex, WRAPPERS[tag]))
        elif tag == 60:
            call = [hex(0x41AF100), hex(0x6493A68), hex(0x6493A90)]
        else:
            runner, fields = B["columns"](col, visit, size, rel)
            methods.add(runner)
            for _, _, _, fn, init in fields:
                methods.update((int(fn, 16), int(init, 16)))
            call = [hex(runner), fields]
        records[str(tag)] = [size, hex(visit), call]
        indices = []
        for values in product(*(range(n) for _, _, n in sites)):
            i = len(samples)
            samples.append(sample(tag, size, values, i+1))
            entries.append((tag, values))
            indices.append(i)
            groups.append([i])
        groups.append(indices[::-1] + indices[:1])
    groups.extend([[0, 2, 1], [11, 17, 12], [29, 31, 30], [53, 32, 54]])
    allowed = methods | set(P.REAL)
    for ids in groups:
        tree, digest = A["run"](col, allowed, [samples[i].ljust(240, b"\0") for i in ids])
        assert tree[92] == b"".join(struct.pack("<Q", entries[i][0]) for i in ids)
        if len(ids) == 1:
            i, = ids
            tag, values = entries[i]
            branch = tree[tag]
            if tag == 60:
                assert branch[2] == struct.pack("<Q", values[0])
                if values[0] == 2:
                    assert branch[0] == samples[i][9:29]
                    assert branch[1] == struct.pack("<QI", i+1, 701+i)
                else:
                    assert branch[:2] == [None, None]
            if tag == 67:
                assert branch[1][1] == struct.pack("<Q", values[0])
                assert branch[1][0] == (samples[i][16:24] if not values[0] else None)
            if tag in (45, 83):
                assert (branch if tag == 45 else branch[0])[2][2][0] == struct.pack("<Q", values[0])
            if tag in (50, 56, 77, 78):
                k = 0 if tag in (56, 78) else 3
                assert branch[k][0] == struct.pack("<Q", values[0])
        cases[",".join(map(str, ids))] = digest
    assert methods <= col.m.seen, [hex(a) for a in methods - col.m.seen]
    return dict(sha256=SHA, records=records, nested=nested, bodies=B["hashes"](image, col, methods),
                samples=[[data.hex(), []] for data in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text() == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["records"]), "actions,",
          len(doc["cases"]), "tagged cases")
