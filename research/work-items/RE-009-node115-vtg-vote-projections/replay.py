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
ARMS = {
    0x54: (0x71, 0x648F8D8, 0x43D10F0),
    0x5E: (0x86, 0x64940F0, 0x4513A70),
}
DESCRIPTORS = {
    0x6467DB0, 0x6467DD8, 0x6473FF8, 0x64772C8, 0x6477570, 0x64777A0,
    0x6479F20, 0x647A268, 0x647A2E0, 0x647A3D0, 0x647A448, 0x647AE40,
    0x6488048, 0x6488070, 0x6488098, 0x64880C0, 0x6488110, 0x6488138,
    0x6488160, 0x6488188, 0x64881B0, 0x64881D8, 0x6488200, 0x6488228,
    0x6488250, 0x6488278, 0x64882A0, 0x64882C8, 0x64882F0, 0x6488318,
    0x64883B8, 0x6488598, 0x64885C0, 0x6488638, 0x6488660, 0x6488778,
    0x648DE18, 0x648E1F0, 0x648E510, 0x648E990, 0x648F608, 0x648F658,
    0x648F680, 0x648F6F8, 0x648F720, 0x648F888, 0x648F8B0, 0x648F8D8,
    0x648F900, 0x64940F0, 0x64943A0,
}
OTHER = {
    0x141B9B0, 0x3C5A430, 0x3C5D4F0, 0x3D68EE0, 0x3D693C0, 0x3D69D80,
    0x3D6A250, 0x41AD070, 0x41AD9A0, 0x41ADC70, 0x41AE280, 0x41AED60,
    0x41AF100, 0x41AFE70, 0x41C70D0,
}
class Collector(P.PCollector):
    def __init__(self, image):
        super().__init__(image)
        rel = image.relative()
        self.methods = {rel[d + off] for d in DESCRIPTORS for off in (24, 32)}
        self.methods.update(OTHER)

    def on_alloc(self, cpu):
        # Accumulated vote fields can require more than 32 leaf writers.
        # This full collector keeps its fixtures entirely below ARENA.
        # Use the otherwise idle tree scratch region of the emulator
        # heap as well, with all fixtures below the first allocation.
        size = cpu.regs[X.RDI]
        at = self.emu.arena
        self.emu.arena = (at + size + 15) & ~15
        assert E.ARENA <= at <= self.emu.arena <= X.HEAP_BASE + X.HEAP_SIZE
        self.emu.allocs.append(size)
        self.allocated.append((at, size))
        cpu.regs[X.RAX] = at

    def _real(self, entry, args, real=P.REAL):
        if real != P.REAL:
            return super()._real(entry, args, real)
        return super()._real(entry, args, set(real) | self.methods)


def words(*args):
    return struct.pack("<" + "Q" * len(args), *args)


def sample(tag, which, seq, base):
    k = bytearray(176)
    fill = []

    def put(b, off, *v):
        b[off:off + 8 * len(v)] = words(*v)

    def allocation(b, off, count, data):
        place = base + 0x100 * len(fill)
        assert len(data) <= 256 and len(fill) < 12
        put(b, off, count, place, count)
        fill.append((place, bytes(data)))

    def strings(b, start, count):
        for i in range(count):
            name = bytes([65 + i, 97 + seq, 65 + len(fill)])
            allocation(b, start + i * 24, len(name), name)

    def names(b, start):
        pairs = bytearray(48)
        strings(pairs, 0, 2)
        allocation(b, start, 1, pairs)
        put(b, start + 16, 0, 1)

    if which < 13:
        put(k, 0, HIGH + which)
        if which in (0, 1, 5):
            strings(k, 8, 4)
            if which == 1:
                nested = bytearray(96)
                strings(nested, 0, 4)
                allocation(k, 104, 2, nested)
                put(k, 128, 93 + seq)
            else:
                put(k, 104, 91 + seq, 92 + seq)
        elif which == 2:
            strings(k, 8, 6)
            put(k, 152, 94 + seq)
        elif which == 3:
            strings(k, 8, 2)
            put(k, 56, 95 + seq)
        elif which in (4, 6):
            strings(k, 8, 1)
            put(k, 32, E.MASK - seq)
        elif which in (7, 8):
            off = 8 if which == 7 else 0
            strings(k, off, 3)
            record = bytearray(32)
            strings(record, 0, 1)
            record[24] = seq
            allocation(k, off + 72, 1, record)
            put(k, off + 88, 0, 1)
            if which == 7:
                put(k, 112, HIGH + seq)
                if seq:
                    strings(k, 120, 1)
            else:
                strings(k, 104, 2)
                other = bytearray(152)
                strings(other, 0, 3)
                put(other, 104, HIGH + 1)
                strings(other, 112, 1)
                allocation(k, 152, 1, other)
        elif which in (9, 10, 11):
            strings(k, 8, 1 if which == 11 else 2)
            names(k, 32 if which == 11 else 56)
            if which == 10:
                named = bytearray(56)
                strings(named, 0, 1)
                names(named, 24)
                allocation(k, 88, 1, named)
            elif which == 11:
                put(k, 64, 96 + seq)
        else:
            allocation(k, 8, 2, b"".join(bytes([j + 15, seq]) + bytes([20 + j])*20
                                          for j in range(2)))
    else:
        assert tag == 0x5E
        put(k, 0, HIGH + which)
        if which == 14:
            k[8], k[9:29] = seq, bytes(range(20))
        elif which in (13, 15, 16, 17):
            strings(k, 8, 1)
            k[32:52] = bytes([seq]) * 20
        elif which == 19:
            put(k, 8, 97 + seq)
            k[16:96] = bytes(range(80))
        else:
            assert which == 20
    return (words(P.TAG_BASE + tag) + k).ljust(P.P_SIZE, b"\0"), fill


def run(col, samples):
    results, tree, kept = col.p_values(samples)
    assert results == [P.V.OK] * len(samples) and not col.leaks(kept)
    return tree, R.digest_lines(tree)


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = Collector(image)
    rows = (PREV / "arms.tsv").read_text(encoding="utf-8").splitlines()
    samples, cases = [], {}
    for tag, (child, desc, visit) in ARMS.items():
        row = rows[tag + 1].split("\t")
        assert f"{child:#04x}@+0x8:{desc:#x}:unmapped:0xb0" == row[5]
        assert rel[desc + 24] == visit and col.m.memory.read(desc + 8, 8) == 176
        assert rel[0x648E990 + 24] == 0x459D000
        groups = []
        for which in range(13 if tag == 0x54 else 21):
            if which == 18:
                continue
            block = []
            for seq in range(1 if which == 20 else 2):
                data, fill = sample(tag, which, seq, P.STRINGS + len(samples) * 0x1000)
                assert all(ptr + len(buf) <= E.ARENA for ptr, buf in fill)
                helper, items = col.dispatch(data)
                assert helper == int(row[3], 16) and items[0][:3] == (child, 8, desc)
                tree, value = run(col, [(data, fill)])
                vote = tree[child]
                if tag == 0x5E:
                    assert vote[1] == words(int(which != 20))
                    if which != 20:
                        assert vote[0][15] == words(5 if which < 13 else which - 13)
                        vote = vote[0][9]
                if which < 13:
                    assert vote[18] == words(which)
                block.append(len(samples))
                cases[str(len(samples))] = value
                samples.append((data, fill))
            if len(block) > 1:
                assert cases[str(block[0])] != cases[str(block[1])]
                cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])[1]
            groups.append(block[-1])
        for start in range(0, len(groups), 5):
            block = groups[start:start + 5]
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
    print(len(ARMS), "arms,", len(doc["bodies"]), "FDEs,", len(doc["samples"]),
          "images,", len(doc["cases"]), "cases")
