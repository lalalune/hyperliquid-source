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
# Index -> (child, offset, descriptor, size, visit, create).
FIELDS = {
    0x3A: (0x4C, 8, 0x648F798, 1, 0x459CA20, 0x459C880),
    0x48: (0x61, 16, 0x6493F38, 1, 0x1419620, 0x14193F0),
    0x50: (0x6A, 72, 0x6493FB0, 1, 0x45144F0, 0x4512870),
    0x52: (0x6F, 8, 0x6493FD8, 1, 0x44EBE70, 0x44EBFC0),
    0x5D: (0x83, 56, 0x64940C8, 1, 0x472EC60, 0x4718930),
    0x63: (0x8C, 8, 0x6494140, 24, 0x4718AD0, 0x459C1B0),
    0x68: (0x91, 8, 0x64941B8, 16, 0x47151C0, 0x459CE90),
    0x6A: (0x94, 8, 0x64941E0, 16, 0x47151C0, 0x459CE90),
    0x6E: (0x98, 8, 0x6494208, 16, 0x45145F0, 0x45127D0),
}
CASES = {
    0x3A: [0, 1, 255], 0x48: [0, 1], 0x50: range(4), 0x52: range(3), 0x5D: range(4),
    0x63: range(2), 0x68: range(4), 0x6A: range(4), 0x6E: [0, 1, (1 << 64) - 1],
}


class Collector(P.PCollector):
    def _real(self, entry, args, real=P.REAL):
        methods = {v for fields in FIELDS.values() for v in fields[4:]}
        return super()._real(entry, args, set(real) | methods | {0x4719270, 0x43D1400, 0x459C710})


def sample(tag, selector):
    b = bytearray(P.P_SIZE)
    fill = []

    def put(pos, *words):
        struct.pack_into("<" + "Q" * len(words), b, pos, *words)

    def text(pos, data):
        ptr = P.STRINGS + pos * 48 + selector * 0x1000 + tag * 8
        put(pos, len(data), ptr, len(data))
        fill.append((ptr, data))

    put(0, P.TAG_BASE + tag)
    n = selector
    if tag in (0x3A, 0x52):
        b[8] = n
    elif tag == 0x48:
        put(8, 0x8877665544332211)
        b[16], b[17] = n, 1
    elif tag == 0x5D:
        b[56] = n
        text(8, b"a" + bytes([n]))
        text(32, b"q")
    elif tag == 0x50:
        b[72] = n
        if n % 2 == 0:
            put(8, 1, 11 + n)
            text(24, b"abc" + bytes([n]))
            put(48, 1 << 63)
        else:
            put(8, 0, 23)
            put(24, 1 << 63)
            text(48, b"z" + bytes([n]))
    elif tag == 0x63:
        put(8, 0xAAAAAAAA00000000 + n, 0x1122334455667788, ~n & ((1 << 64) - 1))
    elif tag in (0x68, 0x6A):
        put(8, n, (tag << 32) + 0x4567)
    elif tag == 0x6E:
        put(8, n, 0x1011121314151617)
    else:
        raise ValueError(tag)
    return bytes(b), fill


def run(col, samples):
    results, tree, kept = col.p_values(samples)
    assert results == [P.V.OK] * len(samples) and not col.leaks(kept)
    return R.digest_lines(tree)


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    col = Collector(image)
    rows = (PREV / "arms.tsv").read_text().splitlines()
    rel = image.relative()
    cases = {}
    samples = []
    blocks = []
    arms = set()
    for tag, (idx, off, desc, size, visit, create) in FIELDS.items():
        assert f"{idx:#04x}@+{off:#x}:{desc:#x}:unmapped:{size:#x}" in rows[tag + 1].split("\t")[5].split()
        assert (rel[desc + 24], rel[desc + 32]) == (visit, create)
        assert col.m.memory.read(desc + 8, 8) == size
        helper, items = col.dispatch(sample(tag, 0)[0])
        assert helper == int(rows[tag + 1].split("\t")[3], 16)
        assert (idx, off, desc) in [tuple(item[:3]) for item in items]
        arms.update([visit, create])
        start = len(samples)
        for selector in CASES[tag]:
            data, fill = sample(tag, selector)
            value = run(col, [(data, fill)])
            altered = bytearray(data)
            altered[-1] ^= 0xA5
            assert run(col, [(bytes(altered), fill)]) == value
            assert run(col, [sample(tag, int(selector == 0))]) != value
            samples.append((data, fill))
            cases[str(len(samples) - 1)] = value
        blocks.append(list(range(start, len(samples))))
    for block in blocks + [[block[-1] for block in reversed(blocks)]]:
        cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])
    arms.update([0x4719270, 0x43D1400, 0x459C710, 0x141B700, P.P_VISIT, P.P_CREATE])
    hashes = {}
    for address in sorted(arms):
        assert address in col.m.seen, hex(address)
        a, b = image.exact_fde(address)
        hashes[hex(a)] = [hex(b), hashlib.sha256(col.m.memory.bytes_at(a, b - a)).hexdigest()]
    return dict(sha256=SHA, bodies=hashes,
                samples=[[data.rstrip(b"\0").hex(), [[at, raw.hex()] for at, raw in fill]]
                         for data, fill in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text() == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(FIELDS), "arms,", len(doc["bodies"]), "FDEs,", len(doc["samples"]),
          "single images,", len(doc["cases"]), "cases, 29 padding and 29 selector controls")
