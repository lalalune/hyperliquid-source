"""Follow the slot 41 action pointer through 0x3b84b80 as data."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-string-fields" / "replay.py"))
B, A, X, P, SHA = C["B"], C["A"], C["X"], C["P"], C["SHA"]
B["RUNNERS"][0x14BBF10] = 3
def words(*args):
    return struct.pack("<" + "Q"*len(args), *args)


def sample(seed, depth, final):
    parts = []
    leaf = words(final, 1000+seed) + bytes(224)
    base = P.STRINGS + seed*0x1000
    for i in range(depth):
        ptr = base + i*0x200
        parts.append((ptr, leaf))
        n = (i + seed) % 3
        vector = ptr + 0x100
        if n:
            parts.append((vector, bytes((j+seed+i) % 256 for j in range(72*n))))
        after = bytes((seed*17 + i + j) % 256 for j in range(72))
        leaf = words(0x86+52, n, vector, n, ptr) + after + bytes(128)
        assert len(leaf) == 240
    return leaf, parts


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"], 0x3D6A8D0, 0x41C70D0}
    cases, records = {}, {}
    assert rel[0x64E94D0] == A["VISIT"]
    for tag in (0, 52, 91):
        k, at, d = A["dispatch"](col, tag+134)
        assert k == tag
        methods.update((rel[d+24], rel[d+32]))
        records[str(k)] = [at, hex(d), hex(rel[d+24]), hex(rel[d+32])]
    for d in (0x647A4E8,):
        methods.update((rel[d+24], rel[d+32]))
    nested = {}
    for visit, size in ((0x3D28020, 104), (0x3D297A0, 48), (0x153E250, 72)):
        runner, fields = B["columns"](col, visit, size, rel)
        methods.update((visit, runner))
        for _, _, _, fn, init in fields:
            methods.update((int(fn, 16), int(init, 16)))
        nested[hex(visit)] = [hex(runner), fields]
    tests = [(n, tag) for n in (1, 2, 3, 4) for tag in (134, 0x15, 134+91)]
    samples = [sample(i, depth, tag) for i, (depth, tag) in enumerate(tests)]
    groups = [[i] for i in range(len(samples))]
    groups += [[0, 1, 2], [3, 0, 5], [11, 6]]
    allowed = methods | set(P.REAL)
    for ids in groups:
        end = P.E.NODES
        try:
            P.E.NODES = X.HEAP_BASE + X.HEAP_SIZE
            tree, digest = C["run"](col, allowed, [samples[i] for i in ids])
        finally:
            P.E.NODES = end
        assert tree[92] == words(52)*len(ids)
        if len(ids) == 1:
            i, = ids
            depth, tag = tests[i]
            for level in range(depth-1, -1, -1):
                assert tree[52][1][1] == words((i+level) % 3)
                tree = tree[52][2][2]
            assert tree[92] == words(tag-134 if tag >= 134 else 20)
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
    print(len(doc["bodies"]), "FDEs,", len(doc["cases"]), "boxed action cases")
