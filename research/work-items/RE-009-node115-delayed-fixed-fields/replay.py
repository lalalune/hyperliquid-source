"""Compare inline delayed action fields against the #115 list runners."""
import hashlib
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-009-node115-delayed-shared-actions"
A = runpy.run_path(str(BASE / "replay.py"))
X, P, SHA = A["X"], A["P"], A["SHA"]
TAGS = [11, 32, 34, 42, 44, 47, 57, 58, 61, 62, 63, 70, 73, 76, 85]
RUNNERS = {0x41AE280: 2, 0x41ADC70: 3, 0x41AD9A0: 4, 0x41AD070: 5, 0x41ADE90: 6}


def columns(col, visitor, size, rel):
    """Read item pointers in runner order, then restore the original runner."""
    old = dict(col.m.calls)
    col._fresh([(P.FIELD, bytes(size))])
    rows, hits = [], []

    def capture(runner):
        def read(m):
            hits.append(runner)
            p = m.regs[X.RSI]
            mem = m.memory
            for k in range(RUNNERS[runner]):
                addr = mem.read(p + 16*k, 8)
                assert mem.read(p + 16*k + 8, 8) == 1
                at = mem.read(addr, 8) - P.FIELD
                desc = mem.read(addr + 8, 8)
                width = mem.read(desc + 8, 8)
                assert at >= 0 and at + width <= size
                rows.append([at, width, hex(desc), hex(rel[desc+24]), hex(rel[desc+32])])
            m.regs[X.RAX] = 0x5A
        return read

    for address in RUNNERS:
        col.m.calls[address] = capture(address)
    try:
        assert col._real(visitor, {X.RDI: P.FIELD, X.RSI: P.NODE}, real=(visitor,)) == 0x5A
    finally:
        col.m.calls = old
    runner, = hits
    return runner, rows


def hashes(image, col, methods):
    result = {}
    for address in sorted(methods & col.m.seen):
        a, b = image.exact_fde(address)
        block = col.m.memory.bytes_at(a, b-a)
        result[hex(a)] = [hex(b), hashlib.sha256(block).hexdigest()]
    return result


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"]}
    records, samples, cases = {}, [], {}
    for tag in TAGS:
        index, off, desc = A["dispatch"](col, tag + 134)
        assert (index, off) == (tag, 8)
        visit, create = rel[desc+24], rel[desc+32]
        width = col.m.memory.read(desc + 8, 8)
        runner, fields = columns(col, visit, width, rel)
        methods.update((visit, create, runner))
        for _, _, _, fn, init in fields:
            methods.update((int(fn, 16), int(init, 16)))
        records[str(tag)] = [width, hex(visit), hex(runner), fields]
        for seed in (11, 79):
            b = bytes((seed + 17*i + tag) % 256 for i in range(width))
            samples.append(struct.pack("<Q", 134 + tag) + b)
    allowed = methods | set(P.REAL)
    groups = [[i] for i in range(len(samples))]
    groups.extend([[i, i+1, i] for i in range(0, len(samples), 2)])
    groups.extend([[i+3, i+1, i+2, i] for i in range(0, len(samples)-2, 4)])
    for ids in groups:
        raw = [samples[i].ljust(240, b"\0") for i in ids]
        tree, digest = A["run"](col, allowed, raw)
        tags = [TAGS[i // 2] for i in ids]
        assert tree[92] == b"".join(struct.pack("<Q", k) for k in tags)
        for tag in set(tags):
            items = [b[8:] for k, b in zip(tags, raw) if k == tag]
            expected = [b"".join(b[p:p+w] for b in items)
                        for p, w, *_ in records[str(tag)][3]]
            assert tree[tag] == expected
        cases[",".join(map(str, ids))] = digest
    assert methods <= col.m.seen
    return dict(sha256=SHA, records=records, bodies=hashes(image, col, methods),
                samples=[[data.hex(), []] for data in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["records"]), "actions,",
          len(doc["cases"]), "fixed-field cases")
