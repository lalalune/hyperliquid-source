"""Read the three-case and eleven-list action projections as data."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-string-fields" / "replay.py"))
B, A, X, P, SHA = C["B"], C["A"], C["X"], C["P"], C["SHA"]
V = runpy.run_path(str(HERE.parent / "RE-009-node115-vtg-three-way" / "replay.py"))
DESCS = (0x6488480, 0x64884A8, 0x6488610, 0x6488660, 0x648A220,
         0x648A248, 0x6488340, 0x648A270, 0x6488520)


def sample(seed):
    raw = bytearray((13*i + seed*17) % 256 for i in range(184))
    parts, fields = [], []
    for i in range(5):
        ptr = P.STRINGS + 0x3000 + seed*256 + i*24
        val = bytes([seed, 0, i, 255]) if seed != i else b""
        raw[24*i:24*i+24] = struct.pack("<QQQ", len(val), ptr, len(val))
        if val:
            parts.append((ptr, val))
        fields.append(struct.pack("<Q", len(val))+val)
    raw[180] = seed % 2
    return (struct.pack("<Q", 134+75)+raw, parts), fields


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"]} | V["OTHER"]
    cases, records, tags = {}, {}, []
    for tag in (17, 75):
        k, at, desc = A["dispatch"](col, tag + 134)
        assert (k, at) == (tag, 8)
        methods.update((rel[desc+24], rel[desc+32]))
        records[str(k)] = [hex(desc), hex(rel[desc+24]), hex(rel[desc+32])]
    assert rel[0x6493E70+24] == rel[int(records["17"][0], 16)+24] == 0x44F51A0
    for d in set(DESCS) | V["DESCRIPTORS"]:
        methods.update((rel[d+24], rel[d+32]))
    samples = []
    for i in range(35):
        tag, (data, parts) = V["sample"](i)
        tags.append(tag)
        samples.append((struct.pack("<Q", 134+17)+data[8:112], parts))
    for n in range(7):
        samples.append(sample(n)[0])
    groups = [[i] for i in range(len(samples))]
    groups.extend([[0, 1], list(range(2, 34)), [34, 1, 23, 0, 33], [36, 35, 40, 38],
                   [41, 34, 2, 35, 0]])
    allowed = methods | set(P.REAL)
    for ids in groups:
        end = P.E.NODES
        try:
            P.E.NODES = X.HEAP_BASE + X.HEAP_SIZE
            tree, digest = C["run"](col, allowed, [samples[i] for i in ids])
        finally:
            P.E.NODES = end
        assert tree[92] == b"".join(struct.pack("<Q", 17 if i < 35 else 75) for i in ids)
        if any(i < 35 for i in ids):
            assert tree[17][10] == b"".join(struct.pack("<Q", tags[i]) for i in ids if i < 35)
        for i in ids:
            if len(ids) != 1 or i < 35:
                continue
            (data, _), fields = sample(i-35)
            b = data[8:]
            assert tree[75] == [b[128:160], b[181:182], *fields[:4],
                                [struct.pack("<Q", b[180])], b[176:180],
                                b[160:168], fields[4], b[168:176]]
        cases[",".join(map(str, ids))] = digest
    return dict(sha256=SHA, records=records, bodies=B["hashes"](image, col, methods),
                samples=C["serialize"](samples), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["cases"]), "cases")
