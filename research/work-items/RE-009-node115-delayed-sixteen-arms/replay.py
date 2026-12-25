"""Offline observation of nested sparse collector calls in delayed action 27."""
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-string-fields" / "replay.py"))
B, A, X, P, SHA = C["B"], C["A"], C["X"], C["P"], C["SHA"]
HIGH = 1 << 63
DESCS = (0x647A3A8, 0x647A308, 0x647A5D8, 0x647A2B8, 0x648E878, 0x647AE68)
EXTRA = {0x3D69BE0, 0x3D69560, 0x3D6B280, 0x3D69220, 0x41AE280, 0x141A8C0}


def words(*args):
    return struct.pack("<" + "Q"*len(args), *args)


def sparse(col, methods, address, b, last):
    old, captured = dict(col.m.calls), []
    col._fresh([(P.FIELD, b.ljust(240, b"\0"))])
    rel = col.emu.image.relative()

    def observe(helper):
        def read(m):
            methods.add(helper)
            mem = m.memory
            p = m.regs[X.RSI]
            for _ in range(16):
                k, ptr, desc = (mem.read(p + i*8, 8) for i in range(3))
                p += 24
                visit, init = rel[desc+24], rel[desc+32]
                methods.update((visit, init))
                width = mem.read(desc+8, 8)
                if k == last:
                    assert width == 8
                    captured.append([k, mem.read(ptr, 8), hex(desc), hex(visit), hex(init)])
                    break
                offset = ptr - P.FIELD
                assert k < last and offset >= 0 and offset+width <= len(b)
                captured.append([k, offset, hex(desc), hex(visit), hex(init)])
            assert captured[-1][0] == last
            m.regs[X.RAX] = 0x5A
        return read

    try:
        for addr in (*P.HELPERS, 0x41AF940, 0x41AFE70):
            col.m.calls[addr] = observe(addr)
        assert col._real(address, {X.RDI: P.FIELD, X.RSI: P.NODE}, (address,)) == 0x5A
    finally:
        col.m.calls = old
    return captured


def lists(col, methods, rel, visit, width):
    runner, fields = B["columns"](col, visit, width, rel)
    methods.update((visit, runner))
    for _, _, _, fn, init in fields:
        methods.update((int(fn, 16), int(init, 16)))
    return [hex(runner), fields]


def run(col, methods, data):
    end = P.E.NODES
    try:
        P.E.NODES = X.HEAP_BASE + X.HEAP_SIZE
        return C["run"](col, methods | set(P.REAL), data)
    finally:
        P.E.NODES = end


def sample(index, seed, ptr):
    b = bytearray((13*i + 41*seed + index) % 256 for i in range(104))
    parts = []
    b[:8] = words(HIGH + index)

    def text(n):
        address = ptr + 0x400 + 8*len(parts)
        data = bytes([seed, index, n, 0]) if n % 3 != 0 else b""
        if data:
            parts.append((address, data))
        return words(len(data), address, len(data))

    def option(n):
        return words(HIGH, 77, 7) if n == 0 else text(n)

    def vector(at, stride, fill):
        pos = ptr + 8*at
        raw = b"".join(fill(i).ljust(stride, bytes([i+3])) for i in range(seed))
        assert len(raw) == seed*stride
        b[at:at+24] = words(seed, pos, seed)
        if raw:
            parts.append((pos, raw))

    if index in (0, 1):
        b[8:32] = text(seed)
        if index == 1:
            b[40:64] = option(seed)
    elif index == 2:
        vector(8, 48, lambda i: bytes([3+i])*24 + text(i+1))
        vector(32, 32, lambda i: words(i+17) + text(i))
        if seed == 0:
            b[56:64] = words(HIGH)
        else:
            vector(56, 21, lambda i: bytes([7+i])*20 + bytes([i % 2]))
    elif index in (3, 7, 9, 10):
        b[8:32] = text(seed)
    elif index == 5:
        b[24:48] = text(seed)
        b[48:72] = text(seed+1)
        b[8:12] = struct.pack("<I", seed % 2)
    elif index == 8:
        b[:24] = text(seed)
        b[24:48] = text(seed+1)
        vector(48, 24, lambda i: text(i))
        b[72:96] = option(seed)
    return words(134+27) + b, parts


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    k, at, desc = A["dispatch"](col, 134+27)
    assert (k, at, rel[desc+24]) == (27, 8, 0x3B69FD0)
    methods = {A["VISIT"], A["CREATE"], A["RUNNER"], rel[desc+24], rel[desc+32]} | EXTRA
    for d in DESCS:
        methods.update((rel[d+24], rel[d+32]))
    nested = {hex(fn): lists(col, methods, rel, fn, size) for fn, size in
              ((0x459CAB0, 32), (0x41D66D0, 48), (0x45A8C90, 32),
               (0x41D6660, 21), (0x3D29210, 96))}
    records, samples, cases, groups = [], [], {}, []
    for index in range(16):
        ids = []
        for seed in range(4):
            i = len(samples)
            data, fill = sample(index, seed, P.STRINGS + 0x500*i)
            handoff = sparse(col, methods, 0x3B69FD0, data[8:], 34)
            assert handoff[-1][1] == index
            if seed == 0:
                records.append(handoff)
            assert handoff == records[index]
            samples.append((data, fill))
            ids.append(i)
            groups.append([i])
        groups.append(ids[::-1])
    assert [item[0] for row in records for item in row[:-1]] == list(range(34))
    groups.extend([[22, 1, 3, 62, 9], [10, 33, 8, 11], [43, 54, 29, 57]])
    for ids in groups:
        tree, digest = run(col, methods, [samples[i] for i in ids])
        assert tree[92] == words(27)*len(ids)
        assert tree[27][34] == words(*(i//4 for i in ids))
        if len(ids) == 1 and ids[0]//4 == 4:
            assert tree[27][11] == [samples[ids[0]][0][16:32], words(2)]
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
    print(len(doc["bodies"]), "FDEs,", len(doc["records"]), "arms,",
          len(doc["cases"]), "sparse action cases")
