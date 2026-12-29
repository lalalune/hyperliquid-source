"""Joint slot 41 projection across all 92 logical action indices."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
U = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-sixteen-arms" / "replay.py"))
X, P, A, B, C, SHA = (U[k] for k in ("X", "P", "A", "B", "C", "SHA"))
words, HIGH = U["words"], U["HIGH"]
PACKETS = ("shared-actions", "fixed-fields", "string-fields", "tagged-fields", "record-sets",
           "map-columns", "optional-buffers", "order-lists", "boxed-action", "inline-lists",
           "sixteen-arms", "shared-table", "action-68")
DESCS = (0x6474380, 0x64758F8, 0x6475920, 0x6475B88, 0x6488138, 0x6488340,
         0x64884F8, 0x648F720, 0x648F748, 0x648F978, 0x64914A0)


def original():
    return {
        18: words(1, 41),
        28: b"\x01",
        35: words(42, 43),
        37: words(42, 43+(1 << 32)),
        39: struct.pack("<III", 44, 45, 0),
        59: words(46, 1),
        65: b"\x02",
        84: words(46, 1),
        91: words(51),
    }



SLOT_DESCS = (0x6478D18, 0x6478908, 0x6478D40, 0x6473FF8, 0x64742B8,
              0x6474358, 0x6477688, 0x6476BC0, 0x647A038, 0x6479F20, 0x6478D68,
              0x6478D90, 0x6474380, 0x6478DB8, 0x6478DE0, 0x6477048, 0x648ED78,
              0x64796C8, 0x64796A0, 0x64652C8)


def delayed(entries):
    data, parts = [], []
    for i, (raw, fill) in enumerate(entries):
        record = bytearray([0xE3]*328)
        record[:16] = words(i % 2, 3*i)
        record[16:256] = raw.ljust(240, b"\0")
        record[256:272] = words(70+i, 90+i)
        record[272:292] = bytes([i+2])*20
        record[292:294] = bytes([i % 2, (i//3) % 2])
        record[294:326] = bytes([30+i])*32
        data.append(bytes(record))
        parts.extend(fill)
    return b"".join(data), parts


def maps(mask):
    address = X.HEAP_BASE + 0xF0000

    def clock(year, day, seconds, fraction):
        return struct.pack("<iII", year*8192+day*16, seconds, fraction)

    times = [clock(0, 60, 1, 7), clock(1970, 1, 11, 33), clock(2000, 366, 86399, 999999999)]
    entries = [
        list(zip(times, [words(39, address, 39), words(0, 8, 0), words(53, address+39*328, 53)])),
        [(bytes([i+1])*20, words(100+i)) for i in range(3)],
        [(bytes([i+5])*20, t) for i, t in enumerate(times)],
    ]
    headers, parts = [], []
    specs = [(40, 16, 272, 8, 406, 408), (32, 24, 96, 8, 318, 320), (32, 20, 8, 228, 362, 368)]
    for i, (width, off, ka, va, count, size) in enumerate(specs):
        tree = mask & (1 << i)
        ptr = X.HEAP_BASE+0xE0000+0x200*i
        data = bytearray([0xCE]*(size if tree else 4*width))
        if tree:
            data[:8] = words(0)
            struct.pack_into("<H", data, count, 3)
        for j, (key, val) in enumerate(entries[i]):
            k = ka+j*len(key) if tree else ((3+j) % 4)*width
            v = va+j*len(val) if tree else k+off
            data[k:k+len(key)] = key
            data[v:v+len(val)] = val
        parts.append((ptr, bytes(data)))
        headers.append(words(HIGH if tree else 4, ptr, 0 if tree else 3, 3))
    return b"".join(headers)+words(0x1234, 0xABC, HIGH), parts


def slot(col, methods, values, field):
    mem = col.m.memory
    mem.reset(X.HEAP_SIZE)
    meta, parts = field
    buf, items = values
    loc = P.V.SCRATCH
    col._fresh([(P.FIELD, meta), (X.HEAP_BASE+0xF0000, buf)]+parts+items)
    limit = P.E.NODES
    P.E.NODES = X.HEAP_BASE+X.HEAP_SIZE
    try:
        allowed = methods | set(P.REAL)
        assert col._real(0x3D263C0, {X.RDI: loc}, allowed) == loc & 255
        assert col._real(0x3D26420, {X.RDI: P.FIELD, X.RSI: loc}, allowed) == P.V.OK
        tree, kept = col.read_tree(loc)
        assert not col.leaks(kept)
        return tree
    finally:
        P.E.NODES = limit


def build():
    # 92 visits together exhaust the standard four MiB synthetic heap.
    # Only this replay needs a larger arena. Restore both harness bounds.
    original_size = X.HEAP_SIZE
    try:
        X.HEAP_SIZE = 16 << 20
        return run()
    finally:
        X.HEAP_SIZE = original_size


def run():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {0x45127D0, 0x4512870, 0x4514C70, 0x45142F0, 0x141B470,
               0x1419C90, 0x14196D0, 0x14199B0, 0x41C70D0, 0x41AED60}
    methods.update((0x3D263C0, 0x3D26420, 0x41ADE90, 0x141B1E0, 0x141B530,
                    0x37CDDE0, 0x37C4430, 0x37C6000, 0x41ADC70, 0x41AE280))
    for d in DESCS+SLOT_DESCS:
        methods.update((rel[d+24], rel[d+32]))
    samples, source = {}, {}
    for name in PACKETS:
        path = HERE.parent / ("RE-009-node115-delayed-"+name) / "oracle.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        assert doc["sha256"] == SHA
        methods.update(int(k, 16) for k in doc["bodies"])
        for i, (data, fill) in enumerate(doc["samples"]):
            raw = bytes.fromhex(data)
            word = int.from_bytes(raw[:8], "little")
            k = 20 if word < 134 else word-134
            if k not in samples or len(fill) < len(samples[k][1]):
                samples[k] = raw, [(p, bytes.fromhex(b)) for p, b in fill]
                source[k] = [name, i]
    for index, b in original().items():
        assert index not in samples
        samples[index] = words(134+index)+b, []
    assert sorted(samples) == list(range(92))
    ordered = [samples[i] for i in range(92)]
    for i, (raw, _) in enumerate(ordered):
        k, at, d = A["dispatch"](col, int.from_bytes(raw[:8], "little"))
        assert k == i and at == (0 if k in (*A["UNITS"], 20) else 8)
        methods.update((rel[d+24], rel[d+32]))
    cases = {}
    for ids in ([i] for i in original()):
        col.m.memory.reset(X.HEAP_SIZE)
        tree, digest = U["run"](col, methods, [ordered[i] for i in ids])
        assert tree[92] == words(*ids)
        cases[",".join(map(str, ids))] = digest
    fields = [maps(mask) for mask in range(8)]
    roots = []
    queues = []
    for ids in (list(range(92)), list(range(91, -1, -1))):
        col.m.memory.reset(X.HEAP_SIZE)
        tree, digest = U["run"](col, methods, [ordered[i] for i in ids])
        assert tree[92] == words(*ids)
        assert len(tree) == 93 and all(item is not None for item in tree)
        cases[",".join(map(str, ids))] = digest
        records = delayed([ordered[i] for i in ids])
        queues.append(records[0].hex())
        expected = None
        for field in fields:
            result = slot(col, methods, records, field)
            assert result[0][1][0][1] == tree
            assert result[0][1][1] == words(39, 0, 53)
            assert result[5] == words(HIGH)
            if expected is None:
                expected = A["R"].digest_lines(result)
            assert expected == A["R"].digest_lines(result)
        roots.append(expected)
    assert roots[0] != roots[1]
    return dict(sha256=SHA, source=source, fields=C["serialize"](fields),
                queues=queues, roots=roots, queue_base=X.HEAP_BASE+0xF0000, bodies=B["hashes"](image, col, methods),
                samples=C["serialize"](ordered), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["cases"]), "joint cases")
