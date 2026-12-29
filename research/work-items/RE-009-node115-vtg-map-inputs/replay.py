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
# P index: child, descriptor, visit, create, visitor, iterator.
MAPS = {
    0x02: (0x2, 0x6493BF0, 0x451D0E0, 0x451CFE0, 0x3C55910, 0x37CBC70),
    0x07: (0x7, 0x6493C40, 0x451D120, 0x451CFE0, 0x3C5FA70, 0x37CBA50),
    0x08: (0x8, 0x6493C68, 0x451D0B0, 0x451CFE0, 0x3C63A30, 0x37C50E0),
    0x0C: (0xC, 0x6493C90, 0x451D190, 0x451CFE0, 0x3C66EB0, 0x37C50E0),
    0x0E: (0xE, 0x6493C90, 0x451D190, 0x451CFE0, 0x3C66EB0, 0x37C50E0),
    0x10: (0x10, 0x6493CB8, 0x451D0F0, 0x451CFE0, 0x3C67630, 0x37C8BE0),
    0x11: (0x11, 0x6493CE0, 0x451D160, 0x451CFE0, 0x3C51580, 0x37C3350),
    0x46: (0x5F, 0x6493F10, 0x451D110, 0x451CFE0, 0x3C5FE30, 0x37C3570),
    0x47: (0x60, 0x6493F10, 0x451D110, 0x451CFE0, 0x3C5FE30, 0x37C3570),
    0x5C: (0x82, 0x6493CE0, 0x451D160, 0x451CFE0, 0x3C51580, 0x37C3350),
}
# By visitor: stride, value offset, key descriptor, value descriptor.
RINGS = {
    0x3C55910: (32, 24, 0x6476D28, 0x6476C60),
    0x3C5FA70: (32, 24, 0x6476D28, 0x6477908),
    0x3C63A30: (32, 24, 0x6476D28, 0x6477B38),
    0x3C66EB0: (32, 24, 0x6476D28, 0x6474380),
    0x3C67630: (33, 32, 0x6477250, 0x6474380),
    0x3C51580: (21, 20, 0x6476F08, 0x6474380),
    0x3C5FE30: (16, 8, 0x6477930, 0x6474380),
}


class Collector(P.PCollector):
    def __init__(self, image):
        super().__init__(image)
        rel = image.relative()
        self.methods = {a for row in MAPS.values() for a in row[2:]}
        for _, _, kd, vd in RINGS.values():
            for d in (kd, vd):
                self.methods.update((rel[d + 24], rel[d + 32]))

    def _real(self, entry, args, real=P.REAL):
        return super()._real(entry, args, set(real) | self.methods)


def words(*args):
    return struct.pack("<" + "Q" * len(args), *args)


def sample(tag, at, tree, count, layout, slots):
    """Independent physical images for the same ordered pairs."""
    extra = []
    stride, value_at, key_desc, _ = RINGS[MAPS[tag][4]]
    kw, vw = slots["key_size"], slots["value_size"]

    def pair(i):
        if key_desc == 0x6476D28:
            addr = at + 0x680 + 8 * i
            data = bytes([ord("a") + i, tag, 0]) if i else b""
            key = words(len(data), addr, len(data))
            extra.append((addr, data))
        else:
            key = bytes([i + 1]) + bytes((tag + k) % 256 for k in range(kw - 1))
        value = bytes([i % 2]) if vw == 1 else bytes(0x70 + k + i for k in range(vw))
        return key, value

    if tree and count:
        shape = E.Tree(3 if count == 3 else [5, 5], layout)
        assert shape.size == count
        # Relocate whole nodes to disjoint ranges for the multi-value replay.
        coord = {node["at"]: at + j * 0x200 for j, node in enumerate(shape.nodes)}
        nodes = {}
        for j, node in enumerate(shape.nodes):
            data = bytearray([0xA5]) * (layout["edges"] + 8 * len(node["edges"]))
            struct.pack_into("<Q", data, layout["parent"], coord.get(node["parent"], 0))
            struct.pack_into("<HH", data, layout["parent_idx"], node["parent_idx"], node["len"])
            for k, edge in enumerate(node["edges"]):
                struct.pack_into("<Q", data, layout["edges"] + 8 * k, coord[edge])
            nodes[node["at"]] = data
        for i, (addr, slot) in enumerate(shape.order):
            key, val = pair(i)
            ka, va = slots["key_offset"] + slot * kw, slots["value_offset"] + slot * vw
            data = nodes[addr]
            data[ka:ka + kw], data[va:va + vw] = key, val
        extra.extend((coord[a], bytes(b)) for a, b in nodes.items())
        header = words(E.TREE_TAG, at, shape.height, count)
    elif tree:
        header = words(E.TREE_TAG, 0, 0, 0)
    elif count:
        cap, head = count + 1, count
        ring = bytearray([0x5A]) * (cap * stride)
        for i in range(count):
            pos = ((i + head) % cap) * stride
            k, v = pair(i)
            ring[pos:pos + kw] = k
            ring[pos + value_at:pos + value_at + vw] = v
        extra.append((at, bytes(ring)))
        header = words(cap, at, head, count)
    else:
        header = bytes(32)
    return (words(P.TAG_BASE + tag) + header).ljust(P.P_SIZE, b"\0"), extra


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
    layouts = {}
    for _, _, _, _, visitor, iterator in sorted(set(MAPS.values())):
        if hex(visitor) in layouts:
            continue
        emu = E.Emulator(image, visitor, P.THREE_LIST_RUNNER, iterator, True)
        lay = E.iterator_layout(image, iterator)
        fit = E.slot_map(emu, lay)
        stride, off, kd, vd = RINGS[visitor]
        n = 0
        for cap in range(1, 9):
            for head in range(cap):
                for length in range(cap + 1):
                    order, got = E.ring_order(emu, stride, off, cap, head, length)
                    assert order == [(head + j) % cap for j in range(length)]
                    assert [d for _, d in got["keys"]] == [kd] * length
                    assert [d for _, d in got["values"]] == [vd] * length
                    n += 1
        for shape in (1, 3, 11, [5, 5], [[5, 6], [7, 8], [9, 10]]):
            tr = E.Tree(shape, lay)
            assert E.tree_pairs(emu, tr, tr.size) == E.expected_pairs(fit, tr.order)
        assert n == 240
        layouts[hex(visitor)] = [lay, fit]
    samples, cases, blocks = [], {}, []
    for tag, (idx, desc, visit, create, visitor, _) in MAPS.items():
        assert f"{idx:#04x}@+0x8:{desc:#x}:unmapped:0x20" == rows[tag + 1].split("\t")[5]
        assert (rel[desc + 24], rel[desc + 32]) == (visit, create)
        assert col.m.memory.read(desc + 8, 8) == 32
        layout, slots = layouts[hex(visitor)]
        start = len(samples)
        for count in (0, 3, 11):
            same = []
            for tree in (False, True):
                base = P.STRINGS + len(samples) * 0x800
                data, fill = sample(tag, base, tree, count, layout, slots)
                helper, items = col.dispatch(data)
                assert helper == P.HELPERS[1] and items[0][:3] == (idx, 8, desc)
                value = run(col, [(data, fill)])
                cases[str(len(samples))] = value
                samples.append((data, fill))
                same.append(value)
            assert same[0] == same[1]
        assert len({cases[str(i)][1] for i in range(start, start + 6)}) == 3
        blocks.append(list(range(start, start + 6)))
    # Each nonempty map can allocate three 32 KiB writers. Stay inside
    # the unchanged 1 MiB arena by splitting dense mixes into two groups.
    dense = [block[-1 - i % 2] for i, block in enumerate(blocks)]
    sparse = [block[0] if i % 2 else block[-1] for i, block in enumerate(blocks)]
    for block in blocks + [dense[:5], dense[5:], sparse]:
        cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])
    hashes = {}
    for address in sorted(col.methods | {P.P_VISIT, P.P_CREATE, P.THREE_LIST_RUNNER}):
        assert address in col.m.seen, hex(address)
        a, b = image.exact_fde(address)
        hashes[hex(a)] = [hex(b), hashlib.sha256(col.m.memory.bytes_at(a, b - a)).hexdigest()]
    return dict(sha256=SHA, bodies=hashes, layouts=layouts,
                samples=[[data.rstrip(b"\0").hex(), [[at, raw.hex()] for at, raw in fill]]
                         for data, fill in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(MAPS), "arms,", len(doc["bodies"]), "FDEs, 1680 rings, 35 trees,",
          len(doc["samples"]), "single images,", len(doc["cases"]), "cases")
