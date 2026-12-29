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
# P index: (child, offset, descriptor, width), in helper order.
ARMS = {
    0x06: [(0x06, 8, 0x6493C18, 48)],
    0x0A: [(0x0A, 8, 0x6491580, 24)],
    0x16: [(0x15, 8, 0x6493D30, 24)],
    0x24: [(0x2C, 8, 0x6493E20, 24), (0x2D, 32, 0x6493E20, 24)],
}
DESCRIPTORS = (
    0x6493C18, 0x6491580, 0x6493D30, 0x6493E20,
    0x648F838, 0x648F860, 0x648F748, 0x648F798,
    0x648E3A8, 0x648E1F0, 0x647A178, 0x647A3F8, 0x647A560, 0x6479F20,
)
BODIES = {0x3D68520, 0x3D69F20, 0x3D6ADA0}


class Collector(P.PCollector):
    def __init__(self, image):
        super().__init__(image)
        rel = image.relative()
        self.methods = BODIES | {rel[d + off] for d in DESCRIPTORS for off in (24, 32)}

    def _real(self, entry, args, real=P.REAL):
        return super()._real(entry, args, set(real) | self.methods)


def words(*args):
    return struct.pack("<" + "Q" * len(args), *args)


def sample(tag, n, at, padding=0xA5):
    raw = bytearray(P.P_SIZE)
    raw[:8] = words(P.TAG_BASE + tag)
    fill = []

    def vector(pos, pointer, chunks):
        data = b"".join(chunks)
        raw[pos:pos + 24] = words(len(chunks), pointer, len(chunks))
        fill.append((pointer, data))

    if tag == 0x06:
        vector(8, at, [bytes([97 + i]) for i in range(n % 5)])
        vector(32, at + 0x40, [words(i + 0x1234567880000000) + bytes([i % 2]) +
                              bytes([padding]) * 7 for i in range(n)])
    elif tag == 0x0A and n:
        layout = dict(parent=0, parent_idx=0x34, len=0x36, edges=0x38)
        tree = E.Tree([5, 5] if n == 11 else n, layout)
        addr = {node["at"]: at + i * 0x80 for i, node in enumerate(tree.nodes)}
        data = {}
        for node in tree.nodes:
            b = bytearray([padding]) * (0x38 + 8 * len(node["edges"]))
            b[:8] = words(addr.get(node["parent"], 0))
            struct.pack_into("<HH", b, 0x34, node["parent_idx"], node["len"])
            for i, edge in enumerate(node["edges"]):
                b[0x38 + 8*i:0x40 + 8*i] = words(addr[edge])
            data[node["at"]] = b
        for i, (key, j) in enumerate(tree.order):
            struct.pack_into("<I", data[key], 8 + 4 * j, 0x11220040 + i)
        fill.extend((addr[k], bytes(b)) for k, b in data.items())
        raw[8:32] = words(at, tree.height, tree.size)
    elif tag == 0x16:
        vector(8, at, [words(0xFFFF112233445566 - i) for i in range(n)])
    elif tag == 0x24:
        raw[56:64] = words(0x8765432101234567 + n)
        for i, count in enumerate((n, 11 - n)):
            vector(8 + 24 * i, at + 0x100 * i,
                   [bytes([i + j + 3]) + bytes(range(19)) for j in range(count)])
    return bytes(raw), fill


def run(col, samples):
    results, tree, kept = col.p_values(samples)
    assert results == [P.V.OK] * len(samples) and not col.leaks(kept)
    return R.digest_lines(tree)


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    col = Collector(image)
    rows = (PREV / "arms.tsv").read_text(encoding="utf-8").splitlines()
    rel = image.relative()
    methods = {hex(d): [hex(rel[d + 24]), hex(rel[d + 32])] for d in DESCRIPTORS}
    samples, cases, blocks = [], {}, []
    for tag, fields in ARMS.items():
        row = rows[tag + 1].split("\t")
        start = len(samples)
        for n in (0, 1, 2, 5, 10, 11):
            base = P.STRINGS + len(samples) * 0x400
            data, fill = sample(tag, n, base)
            helper, items = col.dispatch(data)
            assert helper == int(row[3], 16)
            for idx, off, desc, width in fields:
                assert f"{idx:#04x}@+{off:#x}:{desc:#x}:unmapped:{width:#x}" in row[5].split()
                assert (idx, off, desc) in [item[:3] for item in items]
                assert col.m.memory.read(desc + 8, 8) == width
            value = run(col, [(data, fill)])
            if n and tag in (6, 10):
                assert run(col, [sample(tag, n, base, 0x3C)]) == value
            if n:
                changed = [(a, bytearray(b)) for a, b in fill]
                address, b = max(changed, key=lambda pair: len(pair[1]))
                b[8 if tag == 10 else 0] ^= 0x80
                assert run(col, [(data, [(a, bytes(v)) for a, v in changed])]) != value
            cases[str(len(samples))] = value
            samples.append((data, fill))
        blocks.append(list(range(start, len(samples))))
    for block in blocks + [[block[-1] for block in blocks]]:
        cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])
    hashes = {}
    for address in sorted(col.methods | {P.P_VISIT, P.P_CREATE, P.LIST_RUNNER}):
        assert address in col.m.seen, hex(address)
        a, b = image.exact_fde(address)
        hashes[hex(a)] = [hex(b), hashlib.sha256(col.m.memory.bytes_at(a, b - a)).hexdigest()]
    return dict(sha256=SHA, bodies=hashes, descriptors=methods,
                samples=[[data.rstrip(b"\0").hex(), [[at, raw.hex()] for at, raw in fill]]
                         for data, fill in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(ARMS), "arms,", len(doc["bodies"]), "FDEs,", len(doc["samples"]),
          "single images,", len(doc["cases"]), "cases, 10 padding and 20 payload controls")
