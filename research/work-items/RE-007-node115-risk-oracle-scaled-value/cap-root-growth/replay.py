"""RE-007 #3916. Static two-level promotion from a saturated oracle cap tree."""
import hashlib
import sys
from pathlib import Path

leaf = Path(__file__).resolve().parent.parent / "cap-leaf-split"
sys.path.insert(0, str(leaf))
from replay import blob, build, callers, image, model, record


def left_count(rank):
    return 5 if rank < 5 or rank == 6 else 6


def inspect(read, table, old, leaves, allocations, sizes, moves, child, local):
    sibling, right, root = allocations
    assert [sizes[a] for a in allocations] == [280, 376, 376]
    assert read(table, 8) == 1 << 63 and read(table+8, 8) == root
    assert read(table+16, 8) == 2, ("height", read(table+16, 8))
    assert read(table+24, 8) == 144
    assert read(root+176, 8) == 0 and read(root+274, 2) == 1
    leaves.insert(child+1, sibling)
    rows = []
    parents = []
    lengths = []
    pivot = read(root+184, 8)
    assert pivot == (120 if child < 5 else 144 if child <= 6 else 168)

    def emit(node, i):
        key = read(node+184+8*i, 8)
        tag = read(node+16*i, 8)
        assert tag in (0, 1)
        rows.append(f"{key}:{read(node+16*i+8, 8) if tag else 0}")

    def edge(parent, i, expected):
        assert read(parent+280+8*i, 8) == expected
        assert read(expected+176, 8) == parent
        assert read(expected+272, 2) == i, ("index", i, read(expected+272, 2))

    for k, parent in enumerate((old, right)):
        edge(root, k, parent)
        n = read(parent+274, 2)
        parents.append(n)
        assert n == (left_count(child) if not k else 11-left_count(child))
        for j in range(n+1):
            index = len(lengths)
            node = leaves[index]
            edge(parent, j, node)
            count = read(node+274, 2)
            assert count == {child: left_count(local), child+1: 11-left_count(local)}.get(index, 11)
            lengths.append(count)
            for i in range(count):
                emit(node, i)
            if j < n:
                emit(parent, j)
        if not k:
            emit(root, 0)
    assert len(lengths) == 13 and len(rows) == 144
    return " ".join(rows), pivot, parents, lengths, moves


got = build(leaf, 12)
for caller, path in callers:
    for case, line in enumerate(got):
        rank, tag = divmod(case, 2)
        assert line.startswith(f"{rank} {tag} ")
        rust = line.split(" ", 2)[2]
        actual, pivot, parents, lengths, moves = model(caller, path, rank, tag, 12, inspect=inspect)
        assert actual == rust
        print(hex(caller), rank, tag, pivot, parents, lengths, len(moves),
              *[hashlib.sha256(s.encode()).hexdigest() for s in (actual, rust)])
    inc = path[2]+0xa17
    assert blob[image.offset(inc):image.offset(inc)+3] == bytes.fromhex("48ffc0")
    try:
        model(caller, path, 72, 1, 12, {inc+2: 0xc2}, inspect)
    except AssertionError as err:
        assert err.args == (("height", 1),)
        print("control", hex(inc), "48ffc0 -> 48ffc2", err)
    else:
        raise AssertionError("height mutation missed")
    store = path[2]+0xa93
    assert blob[image.offset(store):image.offset(store)+8] == bytes.fromhex("6641898f10010000")
    try:
        model(caller, path, 60, 0, 12, {store+3: 0x87}, inspect)
    except AssertionError as err:
        assert err.args == (("index", 1, 0),)
        print("control", hex(store), "cx -> ax", err)
    else:
        raise AssertionError("child index mutation missed")
record()
