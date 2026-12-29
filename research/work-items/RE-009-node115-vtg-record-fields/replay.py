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
ARMS = {
    0x1E: [(0x21, 0x30, 0x6493D80, 1), (0x22, 8, 0x6493DA8, 40)],
    0x56: [(0x73, 8, 0x6494000, 48)],
}
DESCRIPTORS = (
    0x6493D80, 0x6493DA8, 0x6494000, 0x648F950, 0x648F680, 0x64939D8,
    0x648F810, 0x648F748, 0x6494230, 0x648F928,
)
BODIES = {0x41AD9A0}


class Collector(P.PCollector):
    def __init__(self, image):
        super().__init__(image)
        rel = image.relative()
        self.methods = BODIES | {rel[d + off] for d in DESCRIPTORS for off in (24, 32)}

    def _real(self, entry, args, real=P.REAL):
        return super()._real(entry, args, set(real) | self.methods)


def words(*args):
    return struct.pack("<" + "Q" * len(args), *args)


def sample(tag, n, index, mask, padding=0xA5):
    first = n | ((padding * 0x01010101) << 32)
    record = (first, 0x9A88776655443322, 17 if mask & 1 else 0,
              0x8102030405060708 if mask & 2 else 0, 0x523456789AABCDEF)
    tail = index if tag == 0x1E else 0x9931111213151617
    return words(P.TAG_BASE + tag, *record, tail).ljust(P.P_SIZE, b"\0"), []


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
        selections = [(n, i, mask) for i in range(3 if tag == 0x1E else 1)
                      for n in range(3 if tag == 0x1E else 4)
                      for mask in range(4 if n < 2 else 1)]
        for n, i, mask in selections:
            data, fill = sample(tag, n, i, mask)
            helper, items = col.dispatch(data)
            assert helper == int(row[3], 16)
            for idx, off, desc, width in fields:
                assert f"{idx:#04x}@+{off:#x}:{desc:#x}:unmapped:{width:#x}" in row[5].split()
                assert (idx, off, desc) in [item[:3] for item in items]
                assert col.m.memory.read(desc + 8, 8) == width
            value = run(col, [(data, fill)])
            assert run(col, [sample(tag, n, i, mask, 0x3C)]) == value
            changed = bytearray(data)
            changed[40 if n < 2 else 16] ^= 0x40
            assert (run(col, [(changed, [])]) == value) == (n == 2)
            cases[str(len(samples))] = value
            samples.append((data, fill))
        end = len(samples)
        assert len({cases[str(k)][1] for k in range(start, end)}) == end - start
        blocks.append(list(range(start, end)))
    for block in blocks + [blocks[0][-3:] + blocks[1][-3:]]:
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
          "single images,", len(doc["cases"]), "cases, 37 padding and 37 payload controls")
