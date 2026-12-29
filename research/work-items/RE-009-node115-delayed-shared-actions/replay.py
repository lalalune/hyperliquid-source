"""Read the #115 VTG dispatch and collector as data. Emit no executable code."""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-009-node115-vtg-p-variants"
sys.path[:0] = [str(ROOT / "tools"), str(PREV)]
for component in ("vtg-record-root", "hash-signature-tracker-root", "tracker-map-traversal"):
    sys.path.append(str(HERE.parent / ("RE-009-node115-" + component)))
import x86_115 as X
import emulate_p as P
import p_reference as R

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
E = P.E
VISIT, CREATE, RUNNER = 0x3714E60, 0x3714DF0, 0x41AED60
# Visitor, iterator, stride, value offset, key descriptor, value descriptor.
MAPS = [
    (0x3C5BE70, 0x37CDDE0, 40, 16, 0x6474358, 0x6477688),
    (0x3C57AD0, 0x37C4430, 32, 24, 0x6476BC0, 0x6473FF8),
    (0x3C68540, 0x37C6000, 32, 20, 0x6476BC0, 0x6474358),
]
UNITS = (0, 5, 64, 72)


def layouts(image):
    result = []
    for visitor, it, stride, offset, kd, vd in MAPS:
        emu = E.Emulator(image, visitor, P.THREE_LIST_RUNNER, it, True)
        layout = E.iterator_layout(image, it)
        fit = E.slot_map(emu, layout)
        for cap in range(1, 9):
            for head in range(cap):
                for n in range(cap + 1):
                    order, got = E.ring_order(emu, stride, offset, cap, head, n)
                    assert order == [(head + i) % cap for i in range(n)]
                    assert [d for _, d in got["keys"]] == [kd] * n
                    assert [d for _, d in got["values"]] == [vd] * n
        for shape in (2, 11, [5, 5], [[5, 6], [7, 8], [9, 10]]):
            tr = E.Tree(shape, layout)
            assert E.tree_pairs(emu, tr, tr.size) == E.expected_pairs(fit, tr.order)
        result.append([layout, fit])
    return result


def dispatch(col, word):
    """Observe both item triples at the sparse helper."""
    col._fresh([(P.FIELD, struct.pack("<Q", word) + bytes(232))])
    old, seen = dict(col.m.calls), []

    def hook(m):
        addr = m.regs[X.RSI]
        child, ptr, desc, last, tag, writer = (m.memory.read(addr + 8*k, 8) for k in range(6))
        assert child == m.memory.read(tag, 8) and last == 92 and writer == 0x64652C8
        seen.append((child, ptr - P.FIELD, desc))
        m.regs[X.RAX] = 0x5A

    col.m.calls[RUNNER] = hook
    try:
        assert col._real(VISIT, {X.RDI: P.FIELD, X.RSI: P.NODE}, real=(VISIT,)) == 0x5A
    finally:
        col.m.calls = old
    result, = seen
    return result


def run(col, methods, data):
    col._fresh([(P.FIELD, bytes(240))])
    assert col._real(CREATE, {X.RDI: P.V.SCRATCH}, methods) == P.V.SCRATCH & 255
    for raw in data:
        col.m.memory.put_bytes(P.FIELD, raw)
        assert col._real(VISIT, {X.RDI: P.FIELD, X.RSI: P.V.SCRATCH}, methods) == P.V.OK
    tree, kept = col.read_tree(P.V.SCRATCH)
    assert not col.leaks(kept)
    return tree, R.digest_lines(tree)


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = P.PCollector(image)
    assert [rel[0x6478D68 + n] for n in (24, 32)] == [VISIT, CREATE]
    table, methods = [], {VISIT, CREATE, RUNNER, P.P_VISIT, P.P_CREATE}
    for tag in range(92):
        index, off, desc = dispatch(col, 0x86 + tag)
        assert tag == index
        width = col.m.memory.read(desc + 8, 8)
        assert off + width <= 240
        visit, create = (rel[desc + k] for k in (24, 32))
        if tag in UNITS:
            assert (width, off) == (0, 0)
            methods.update([visit, create])
        elif tag == 20:
            assert (width, off, visit, create) == (240, 0, P.P_VISIT, P.P_CREATE)
        else:
            assert width > 0 and off == 8
        table.append([tag, off, width, hex(desc), hex(visit), hex(create)])
    for raw in range(0x86):
        assert dispatch(col, raw) == (20, 0, 0x6469468)
    assert len({r[0] for r in table}) == 92
    allowed = methods | set(P.REAL)
    cases, samples = {}, []
    # Use two single-word P values and a unit P value for the shared arm.
    for raw, payload in [(0x86, 0), (0x8B, 0), (0xC6, 0), (0xCE, 0),
                         (0x15, 0x123456789), (0x15, 0x987654321), (0x26, 0)]:
        data = struct.pack("<QQ", raw, payload).ljust(240, b"\0")
        tree, result = run(col, allowed, [data])
        tag = 20 if raw < 0x86 else raw - 0x86
        assert tree[92] == struct.pack("<Q", tag)
        if tag in UNITS:
            assert tree[tag] == []
        else:
            assert tree[tag][155] == struct.pack("<Q", raw - 0x14)
        cases[str(len(samples))] = result
        samples.append(data)
    for block in [[1, 0, 3, 2, 1], [4, 5, 6], [0, 4, 1, 5, 6, 2, 3]]:
        cases[",".join(map(str, block))] = run(col, allowed, [samples[i] for i in block])[1]
    hashes = {}
    assert methods <= col.m.seen
    for address in sorted(methods | {a for row in MAPS for a in row[:2]} | {0x3D265A0}):
        a, b = image.exact_fde(address)
        hashes[hex(a)] = [hex(b), hashlib.sha256(col.m.memory.bytes_at(a, b - a)).hexdigest()]
    return dict(sha256=SHA, bodies=hashes, rows=table, layouts=layouts(image),
                samples=[[data.rstrip(b"\0").hex(), []] for data in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs, 92 indexed and 134 fallback handoffs,",
          len(doc["cases"]), "collector cases, 720 rings and 12 trees")
