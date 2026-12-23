"""RE-009. Recover the five maps around slot 39's nested vote keys."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE.parent / "RE-009-node115-validator-vote-key")]
from check import E, X, SHA, Trace, records, require

# visitor, iterator, ring stride, ring value offset, parent, key base,
# key width, value base, value width, count, edges, key method, value method
ROWS = [
    (0x3C54DC0, 0x37CB3C0, 304, 176, 0xD10, 0x580, 176, 0, 128, 0xD1A, 0xD20, 0x459D000, 0x37BD880),
    (0x3C5DC70, 0x37CC960, 40, 0, 0, 0x1C4, 0, 8, 40, 0x1C2, 0x1C8, 0x3B84CF0, 0x3657C20),
    (0x3C54280, 0x37C7030, 64, 0, 0x2C0, 0x2CC, 0, 0, 64, 0x2CA, 0x2D0, 0x3B84CF0, 0x364D0D0),
    (0x3C51D00, 0x37C4430, 32, 24, 0, 0x60, 20, 8, 8, 0x13E, 0x140, 0x41F8050, 0x43C6A50),
    (0x3C5F6B0, 0x37C5980, 20, 20, 0, 8, 20, 0xE8, 0, 0xE6, 0xE8, 0x41F8050, 0x3B84CF0),
]


def verify(t, row):
    visitor, iterator, stride, off, parent, k, kw, v, vw, count, edges, kt, vt = row
    t.fdes.update([visitor, iterator])
    emu = E.Emulator(t.image, visitor, 0x41ADC70, iterator, True)
    layout = E.iterator_layout(t.image, iterator)
    meta = tuple(layout[x] for x in ("parent", "parent_idx", "len", "edges"))
    require(meta == (parent, count - 2, count, edges), "metadata " + hex(iterator))
    fit = E.slot_map(emu, layout)
    require(fit == dict(key_offset=k, key_size=kw, value_offset=v, value_size=vw), "columns")

    def check(got, ptrs):
        keys = [(p, t.method(d)) for p, d in got["keys"]]
        values = [(p, t.method(d)) for p, d in got["values"]]
        require(keys == [(a, kt) for a, _ in ptrs], "key")
        require(values == [(b, vt) for _, b in ptrs], "value")
        require([(t.method(d), n) for _, d, n in got["extra"]] == [(0x14199B0, len(ptrs))], "count")

    rings = 0
    for capacity in range(1, 10):
        for head in range(2 * capacity):
            for n in range(capacity + 1):
                ptrs = [E.BUFFER + stride * ((head + i) % capacity) for i in range(n)]
                check(emu.run([capacity, E.BUFFER, head, n]), [(p, p + off) for p in ptrs])
                rings += 1
    shapes = [*range(1, 12), [1, 1], [5, 7, 11], [5] * 12, [[5, 6], [7, 8], [9, 10]]]
    for shape in shapes:
        tree = E.Tree(shape, layout)
        ptrs = [(node + k + i * kw, node + v + i * vw) for node, i in tree.order]
        check(emu.run([E.TREE_TAG, tree.root, tree.height, tree.size], tree.images()), ptrs)
    # Separate wrong key, value and count expectations must each fail.
    for bad_key, bad_val, shortened in [(1, 0, False), (0, 1, False), (0, 0, True)]:
        got = emu.run([2, E.BUFFER, 1, 2])
        wrong = [(p + bad_key, p + off + bad_val) for p in (E.BUFFER + stride, E.BUFFER)]
        if shortened:
            p, d, n = got["extra"][0]
            got["extra"] = [(p, d, n - 1)]
        try:
            check(got, wrong)
        except ValueError as exc:
            require(str(exc) == ("count" if shortened else "key" if bad_key else "value"), exc)
        else:
            raise ValueError("accepted incorrect column")
    print(f"{visitor:#x} {iterator:#x} ring={rings} tree={len(shapes)} negative=3")


def main():
    print("SHA-256", SHA)
    t = Trace(X.load_image(ROOT / "artifacts/node/115/hl-node", SHA))
    for row in ROWS:
        verify(t, row)
    require(records(t) == (HERE / "visitors.txt").read_text(), "body or descriptor drift")
    print(len(t.fdes), "indexed FDEs,", len(t.methods), "descriptors")


if __name__ == "__main__":
    main()
