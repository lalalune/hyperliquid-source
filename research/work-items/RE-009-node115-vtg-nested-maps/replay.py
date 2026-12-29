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
    0x4B: [(0x66, 8, 0x6493F60, 32)],
    0x59: [(0x76, 8, 0x6494050, 48), (0x77, 56, 0x6494078, 32), (0x78, 88, 0x64940A0, 32)],
}
# visitor, iterator, stride, value offset, key descriptor, value descriptor
MAPS = [
    (0x3C4E4B0, 0x37C4430, 32, 24, 0x6476BC0, 0x6476C60),
    (0x3C61FF0, 0x37CC510, 72, 24, 0x6476D28, 0x64778B8),
    (0x3C5EB70, 0x37C96C0, 56, 8, 0x6477890, 0x64778B8),
]
DESCRIPTORS = {
    0x6493F60, 0x6494050, 0x6494078, 0x64940A0, 0x648F900, 0x648F608, 0x648F680,
    0x6494270, 0x6491508, 0x6491530, 0x648F7E8, 0x648F630, 0x648EC10, 0x648E698,
} | {d for fields in MAPS for d in fields[-2:]}


class Collector(P.PCollector):
    def __init__(self, image):
        super().__init__(image)
        rel = image.relative()
        self.methods = {rel[d + off] for d in DESCRIPTORS for off in (24, 32)}
        self.methods.update(a for row in MAPS for a in row[:2])
        self.methods.add(0x41AD070)

    def on_alloc(self, cpu):
        # The two maps can create over 32 leaf writers of 32 KiB each.
        # This full collector keeps its fixtures entirely below ARENA.
        # Use the otherwise idle tree scratch region of the emulator
        # heap as well, without changing the separate pointer probes.
        size = cpu.regs[X.RDI]
        at = self.emu.arena
        self.emu.arena = (at + size + 15) & ~15
        assert E.ARENA <= at <= self.emu.arena <= X.HEAP_BASE + X.HEAP_SIZE
        self.emu.allocs.append(size)
        self.allocated.append((at, size))
        cpu.regs[X.RAX] = at

    def _real(self, entry, args, real=P.REAL):
        return super()._real(entry, args, set(real) | self.methods)


def words(*args):
    return struct.pack("<" + "Q" * len(args), *args)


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


def sample(tag, kind, flags, coords, at):
    data = bytearray(P.P_SIZE)
    data[:8] = words(P.TAG_BASE + tag)
    fill = []

    def buffer(ptr, raw):
        fill.append((ptr, raw))
        return words(len(raw), ptr, len(raw))

    def record(n, ptr):
        raw = bytearray(48)
        raw[:16] = words(0xACACACAC00000000 | (n & 1), 0x8877665544332211 + n)
        if n & 2:
            raw[16:40] = words(1 << 63, 0, 0)
        else:
            raw[16:40] = buffer(ptr, bytes([97, 98, n]))
        raw[40:43] = bytes([n % 3, (n + 1) % 3, n % 4])
        return bytes(raw)

    def entries(j, count, tree):
        pos = at + j * 0x800
        layout, slots = coords[j]
        _, _, stride, off, _, _ = MAPS[j]
        if not count:
            return words(E.TREE_TAG if tree else 0, 0, 0, 0)
        if tree:
            b = bytearray([0x93]) * layout["edges"]
            struct.pack_into("<Q", b, layout["parent"], 0)
            struct.pack_into("<H", b, layout["len"], count)
        else:
            b = bytearray([0xA4]) * ((count + 1) * stride)
        for i in range(count):
            if tree:
                ka = slots["key_offset"] + slots["key_size"] * i
                va = slots["value_offset"] + slots["value_size"] * i
            else:
                ka = (count + i) % (count + 1) * stride
                va = ka + off
            ptr = pos + 0x500 + i * 0x20
            if j == 0:
                key, value = bytes([i + 1]) * 20, words(0xFEDD114405020300 + i)
            else:
                key = buffer(ptr, bytes([65 + i, 0x6B])) if j == 1 else bytes([i])
                value = record(i + j + kind, ptr + 8)
            assert len(key) == slots["key_size"] and len(value) == slots["value_size"]
            b[ka:ka + len(key)], b[va:va + len(value)] = key, value
        fill.append((pos, bytes(b)))
        return words(E.TREE_TAG, pos, 0, count) if tree else words(count + 1, pos, count, count)

    if tag == 0x4B:
        if kind == 2:
            data[8:40] = entries(0, 0 if flags < 2 else 4, flags & 1)
        else:
            assert kind in (0, 1, 3, 4, 5)
            data[8:16] = words(E.TREE_TAG + kind + 1)
            if kind == 0:
                data[16:36] = bytes(range(20))
            if kind in (1, 5):
                data[16] = flags
    else:
        data[8:56] = record(kind, at + 0x700)
        data[56:88] = entries(1, 3 if kind & 1 else 0, flags & 1)
        data[88:120] = entries(2, 2 if kind & 2 else 0, flags & 2)
    return bytes(data), fill


def run(col, samples):
    results, tree, kept = col.p_values(samples)
    assert results == [P.V.OK] * len(samples) and not col.leaks(kept)
    return tree, R.digest_lines(tree)


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = Collector(image)
    coords = layouts(image)
    rows = (PREV / "arms.tsv").read_text(encoding="utf-8").splitlines()
    samples, cases, groups = [], {}, []
    for tag, fields in ARMS.items():
        row = rows[tag + 1].split("\t")
        for kind in range(6 if tag == 0x4B else 4):
            length = 4 if tag == 0x59 or kind == 2 else 2 if kind in (1, 5) else 1
            block = []
            for flags in range(length):
                addr = P.STRINGS + len(samples) * 0x1800
                data, fill = sample(tag, kind, flags, coords, addr)
                assert all(ptr + len(buf) <= E.ARENA for ptr, buf in fill)
                helper, items = col.dispatch(data)
                assert helper == int(row[3], 16)
                for child, off, desc, size in fields:
                    assert f"{child:#04x}@+{off:#x}:{desc:#x}:unmapped:{size:#x}" in row[5].split()
                    assert (child, off, desc) in [item[:3] for item in items]
                    assert col.m.memory.read(desc + 8, 8) == size
                tree, value = run(col, [(data, fill)])
                if tag == 0x4B:
                    assert tree[0x66][4] == words(kind)
                block.append(len(samples))
                cases[str(len(samples))] = value
                samples.append((data, fill))
            if tag == 0x59:
                assert all(cases[str(i)] == cases[str(block[0])] for i in block)
            if tag == 0x4B and kind == 2:
                assert cases[str(block[0])] == cases[str(block[1])]
                assert cases[str(block[2])] == cases[str(block[3])]
            groups.append(block)
    for block in [[g[-1] for g in groups[:6]], [g[-1] for g in groups[6:]]]:
        cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])[1]
    hashes = {}
    for address in sorted(col.methods | {P.P_VISIT, P.P_CREATE, P.THREE_LIST_RUNNER}):
        assert address in col.m.seen, hex(address)
        a, b = image.exact_fde(address)
        hashes[hex(a)] = [hex(b), hashlib.sha256(col.m.memory.bytes_at(a, b - a)).hexdigest()]
    return dict(sha256=SHA, bodies=hashes, layouts=coords,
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
          "images,", len(doc["cases"]), "cases, 720 ring handoffs and 12 tree traversals")
