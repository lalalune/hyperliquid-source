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
HIGH = 1 << 63
DESCRIPTORS = {
    0x6482850, 0x6482878, 0x64828A0, 0x64828C8, 0x64828F0, 0x64880E8,
    0x6488138, 0x6488340, 0x64884F8, 0x64885E8, 0x648DAD8, 0x648DB50,
    0x648DB78, 0x648DBA0, 0x648DBC8, 0x648E330, 0x648E4E8, 0x648EAF8,
    0x648EBE8, 0x648EC60, 0x648EE40, 0x6493E70, 0x6493E98,
}
OTHER = {
    0x141B9B0, 0x41ADE90, 0x41AE280, 0x41AEEA0, 0x41AF940, 0x41C70D0,
}


class Collector(P.PCollector):
    def __init__(self, image):
        super().__init__(image)
        rel = image.relative()
        self.methods = {rel[d + off] for d in DESCRIPTORS for off in (24, 32)}
        self.methods.update(OTHER)

    def _real(self, entry, args, real=P.REAL):
        if real != P.REAL:
            return super()._real(entry, args, real)
        return super()._real(entry, args, set(real) | self.methods)


def words(*args):
    return struct.pack("<" + "Q" * len(args), *args)


def sample(n):
    b = bytearray(P.P_SIZE)
    b[:8] = words(P.TAG_BASE + 0x27)
    b[112:132] = bytes(range(20, 40))
    fill = []

    def buffer(at, present=True):
        if not present:
            b[at:at+8] = words(HIGH)
            return
        ptr = P.STRINGS + n * 256 + at
        data = bytes([at, 0, n]) if n != 0 else b""
        b[at:at+24] = words(len(data), ptr, len(data))
        fill.append((ptr, data))

    if n < 2:
        tag = 0
        buffer(8)
        buffer(32)
        b[56:64] = words(HIGH + n)
        b[64:68] = b"abcd"
        b[68:88] = bytes(range(20))
        b[88] = n
        b[96:104] = words(99 - n)
        b[104] = 1 - n
    elif n < 34:
        tag, flags = 1, n - 2
        b[8:32] = words(HIGH, 0x5A5A5A5A00000000 | (flags & 1), 74 + flags)
        buffer(32, flags & 2)
        buffer(56, flags & 4)
        b[80] = (flags >> 3) & 1
        b[81:85] = b"wxyz"
        b[85] = flags & 1
        b[86] = (flags >> 4) & 1
        b[87:107] = bytes(range(20))
        b[107] = flags % 3
    else:
        tag = 2
        b[8:16] = words(HIGH + 1)
    return tag, (bytes(b), fill)


def run(col, samples):
    results, tree, kept = col.p_values(samples)
    assert results == [P.V.OK] * len(samples) and not col.leaks(kept)
    return tree, R.digest_lines(tree)


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = Collector(image)
    row = (PREV / "arms.tsv").read_text(encoding="utf-8").splitlines()[0x28].split("\t")
    assert row[5] == "0x32@+0x8:0x6493e70:unmapped:0x68 0x33@+0x70:0x6493e98:addr20:0x14"
    assert rel[0x6493E70 + 24] == 0x44F51A0
    cases, samples = {}, []
    for n in range(35):
        tag, (data, fill) = sample(n)
        helper, items = col.dispatch(data)
        assert helper == int(row[3], 16)
        assert [entry[:3] for entry in items[:-1]] == [(50, 8, 0x6493E70), (51, 112, 0x6493E98)]
        tree, result = run(col, [(data, fill)])
        assert tree[50][10] == words(tag) and tree[51] == data[112:132]
        changed = bytearray(data)
        changed[111] ^= 0xA5
        assert run(col, [(changed, fill)])[1] == result
        changed[113] ^= 0xA5
        assert run(col, [(changed, fill)])[1] != result
        cases[str(n)] = result
        samples.append((data, fill))
    assert len({value[1] for value in cases.values()}) == len(samples)
    for block in ([0, 1], list(range(2, 34)), [34, 1, 23, 0, 33]):
        cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])[1]
    hashes = {}
    for address in sorted(col.methods | {P.P_VISIT, P.P_CREATE}):
        if address in col.m.seen:
            a, b = image.exact_fde(address)
            hashes[hex(a)] = [hex(b), hashlib.sha256(col.m.memory.bytes_at(a, b - a)).hexdigest()]
    return dict(sha256=SHA, bodies=hashes,
                descriptors={hex(d): [hex(rel[d + off]) for off in (24, 32)] for d in DESCRIPTORS},
                samples=[[data.rstrip(b"\0").hex(), [[at, raw.hex()] for at, raw in fill]]
                         for data, fill in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["samples"]), "images,",
          len(doc["cases"]), "cases, 35 padding and 35 address checks")
