"""Feed ordered DEX maps through the slot 1 visitor with the offline #115 interpreter."""
import hashlib
import importlib.util
from pathlib import Path
import sys

if not __debug__:
    raise SystemExit("assertions required")

HERE = Path(__file__).resolve().parent
source = HERE.parent / "RE-009-i11359-compact-book-records" / "verify.py"
spec = importlib.util.spec_from_file_location("book_records", source)
book = importlib.util.module_from_spec(spec)
spec.loader.exec_module(book)
q = book.q
# Iterator, parent, keys, values, count, edges.
SERIES = (0x37C4880, 0, 8, 0x60, 0x16A, 0x170)
OUTER = (0x37C3DB0, 0x160, 0x168, 0, 0x246, 0x248)
LEFT = (0x37C78D0, 0, 8, 0x60, 0x4DA, 0x4E0)
RIGHT = (0x37C9E40, 0, 8, 0x60, 0x42A, 0x430)
NAMES = (0x37C76A0, 0x4D0, 0x4D8, 0, 0x532, 0x538)
LAYOUTS = (SERIES, OUTER, LEFT, RIGHT, NAMES)


def fixture(mask):
    c = book.Case(115, [])
    dex = bytearray(512)
    order = (3, 7, 19)
    clock = book.d((2026 << 13) | (200 << 4) | 3) + book.d(3600) + book.d(5)

    def mapping(entries, layout):
        if mask & (1 << LAYOUTS.index(layout)):
            return c.tree_map(entries, 1 if len(entries) > 1 else 0, layout)
        return c.ring([k.ljust(24 if layout == OUTER else 8, b"\xab") + v for k, v in entries])

    dex[312:344] = mapping([(q(i), c.vector([q(i + j) for j in range(i % 3)]))
                            for i in order], SERIES)
    for offset, layout, width in ((416, LEFT, 104), (448, RIGHT, 88)):
        outer = []
        for user in order:
            entries = []
            for i in (order if user == 3 else [] if user == 7 else [7]):
                v = bytearray([i + user] * width)
                if layout == LEFT:
                    v[34] = i & 1
                    v[72:84] = clock
                else:
                    v[50] = 0
                entries.append((q(i), bytes(v)))
            outer.append((bytes([user]) * 20, mapping(entries, layout)))
        dex[offset:offset + 32] = mapping(outer, OUTER)
    names = []
    for i in order:
        v = bytearray(112)
        v[:24] = c.vector([bytes([65 + i])])
        v[72:80] = q(book.NICHE)
        v[96:108] = clock
        names.append((q(i), bytes(v)))
    dex[480:512] = mapping(names, NAMES)
    c.field = c.vector([dex, bytes(512)])
    return c


def main():
    native = book.Native()
    print("RE-009-i11359-perp-dex-map-trees", book.X.SHA256)
    expected = None
    # Each of the five layouts switches independently. The two outer
    # position maps share one layout and switch together.
    for mask in range(1 << len(LAYOUTS)):
        c = fixture(mask)
        native.entered.clear()
        leaves, steps = native.run(c.field, c.memory, book.PERP_DEXS)
        print(f"{mask:05b}", len(c.memory), "allocations", len(leaves), "leaves", steps, "steps")
        for i, layout in enumerate(LAYOUTS):
            assert (layout[0] in native.entered) == bool(mask & (1 << i))
        if expected is None:
            expected = leaves
        else:
            assert leaves == expected, mask
    # Keep the all-tree image with the reference leaves from all rings.
    for addr, *_ in LAYOUTS:
        start, end = native.image.exact_fde(addr)[:2]
        off = native.image.offset(start)
        print(hex(start), hex(end), hashlib.sha256(native.image.blob[off:off + end - start]).hexdigest())
    lines = [f"field\t0\t{c.field.hex()}"]
    lines.extend(f"node\t{addr}\t{data.hex()}" for addr, data in c.memory.items())
    lines.extend(f"leaf\t{book.dotted(path)}\t{data.hex() or '-'}" for path, data in expected)
    for addr, parent, _, _, count, _ in LAYOUTS:
        node = c.at[addr]
        for off in (parent, count - 2, count):
            lines.append(f"reject\t{node}\t{off}")
    text = "\n".join(lines) + "\n"
    path = HERE / "native.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text, encoding="utf-8")
    assert text == path.read_text(encoding="utf-8")
    print("native.tsv", hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
