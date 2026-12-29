"""Slot 41 action lists with owned buffers and sentinel-selected fields."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / "RE-009-node115-delayed-fixed-fields"
B = runpy.run_path(str(SOURCE / "replay.py"))
B["RUNNERS"].update({0x41AE3E0: 7, 0x41AD3C0: 9})
A, X, P, SHA = B["A"], B["X"], B["P"], B["SHA"]

TAGS = [1, 6, 7, 8, 15, 19, 22, 26, 29, 31, 33, 38, 40, 48, 49, 51, 53, 54, 55,
        69, 74, 80, 81, 82, 88]
# Direct calls, or the sparse string/ordinal visitor in case 88.
WRAPPERS = {
    6: (0x4507060, 0x4507070), 8: (0x459C7E0, 0x459CA50),
    15: (0x4507060, 0x4507070), 19: (0x4507060, 0x4507070),
    22: (0x459C800, 0x459C980), 26: (0x4507060, 0x4507070),
    88: (0x4507060, 0x4507070),
}
OPTION = (0x4513EF0, 0x4514570, 0x4514670)
HIGH = 1 << 63


def sample(tag, record, seed, address):
    size, _, _, fields = record
    b = bytearray((17*i + tag + 31*seed) % 256 for i in range(size))
    fill = []
    for at, _, _, method, _ in fields:
        method = int(method, 16)
        if method in OPTION or method in (0x4507070, 0x459CA50, 0x459C980):
            if (method in OPTION or tag == 88) and seed == 0:
                struct.pack_into("<Q", b, at, HIGH)
            else:
                value = bytes([0, tag, seed, at, 255]) if seed != 1 else b""
                p = address + at
                struct.pack_into("<QQQ", b, at, len(value), p, len(value))
                if value:
                    fill.append((p, value))
        elif method == 0x4514C70:
            struct.pack_into("<I", b, at, seed % 2)
        elif method in (0x3D38910, 0x3D66060):
            b[at] = seed
    return struct.pack("<Q", tag + 134) + bytes(b), fill


def run(col, allowed, samples):
    col._fresh([(P.FIELD, bytes(240))] + [row for _, parts in samples for row in parts])
    loc = P.V.SCRATCH
    assert col._real(A["CREATE"], {X.RDI: loc}, allowed) == loc & 255
    for raw, _ in samples:
        col.m.memory.put_bytes(P.FIELD, raw.ljust(240, b"\0"))
        assert col._real(A["VISIT"], {X.RDI: P.FIELD, X.RSI: loc}, allowed) == P.V.OK
    tree, kept = col.read_tree(loc)
    assert not col.leaks(kept)
    return tree, A["R"].digest_lines(tree)


def serialize(samples):
    return [[data.hex(), [[p, v.hex()] for p, v in fill]] for data, fill in samples]


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"], 0x41C70D0, 0x43CE3E0, 0x43CE3F0, 0x141A8C0}
    records, samples, cases, groups = {}, [], {}, []
    for tag in TAGS:
        index, off, desc = A["dispatch"](col, tag + 134)
        assert (index, off) == (tag, 8)
        visit, create = rel[desc+24], rel[desc+32]
        width = col.m.memory.read(desc + 8, 8)
        methods.update((visit, create))
        if tag in WRAPPERS:
            assert width == (32 if tag == 8 else 24)
            init, fn = WRAPPERS[tag]
            fields = [[0, 24, None, hex(fn), hex(init)]]
            methods.update((init, fn))
            runner = 0 if tag != 88 else A["RUNNER"]
        else:
            runner, fields = B["columns"](col, visit, width, rel)
            methods.add(runner)
            for _, _, _, fn, init in fields:
                methods.update((int(fn, 16), int(init, 16)))
        record = [width, hex(visit), hex(runner), fields]
        records[str(tag)] = record
        first = len(samples)
        for seed in range(4):
            i = len(samples)
            samples.append(sample(tag, record, seed, P.STRINGS + 256*i))
            groups.append([i])
        groups.append([first+2, first, first+3, first+1])
    groups.extend([[8*i+2, 8*i+6, 8*i+1] for i in range(12)])
    allowed = methods | set(P.REAL)
    for ids in groups:
        tree, digest = run(col, allowed, [samples[i] for i in ids])
        tags = [TAGS[i//4] for i in ids]
        assert tree[92] == b"".join(struct.pack("<Q", k) for k in tags)
        if len(ids) == 1:
            tag, seed = tags[0], ids[0] % 4
            if tag in (49, 74):
                assert tree[tag][4 if tag == 49 else 0][0] == struct.pack("<Q", seed)
            if tag == 88:
                assert tree[tag][1] == struct.pack("<Q", int(seed == 0))
            if tag in WRAPPERS and (tag != 88 or seed):
                value = samples[ids[0]][1]
                raw = value[0][1] if value else b""
                assert tree[tag][0] == struct.pack("<Q", len(raw)) + raw
        cases[",".join(map(str, ids))] = digest
    assert methods <= col.m.seen, sorted(hex(x) for x in methods-col.m.seen)
    return dict(sha256=SHA, records=records, bodies=B["hashes"](image, col, methods),
                samples=serialize(samples), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["records"]), "actions,",
          len(doc["cases"]), "buffer cases")
