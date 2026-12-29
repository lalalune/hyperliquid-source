"""Offline #115 parent selection with the real recursive clone."""
import struct
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'collector-boundaries'))
from compare import Reader, X, check, e

SHAPES = [(), (1,), (11,), (1, 5), (11, 11), (5, 5, 5)]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def image():
    blob = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha256(blob).hexdigest(), DIGEST)
    print(DIGEST)
    return X.Image(blob)


class TreeReader(Reader):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        del self.m.calls[e.READ_SUBTREE_CLONE]
        self.m.real |= {e.READ_SUBTREE_CLONE}

    def seed(self, shape):
        mem = self.m.memory
        self.nodes = []
        self.count = 0

        def node(widths, parent, index):
            p = e.H + 0x100000 + len(self.nodes)*336
            self.nodes.append(p)
            width = widths[0]
            # Twelve keys: five left, separator, six right.
            if shape == (1, 5) and parent and index:
                width += 1
            mem.write(p, 8, parent)
            mem.write(p+228, 2, index)
            mem.write(p+230, 2, width)
            for i in range(width+1):
                if len(widths) > 1:
                    mem.write(p+232+i*8, 8, node(widths[1:], p, i))
                if i < width:
                    mem.put_bytes(p+8+i*20, bytes(v for j in range(10) for v in (j, self.count)))
                    self.count += 1
            return p

        root = node(shape, 0, 0) if shape else 0
        self.original = {p: mem.bytes_at(p, 328) for p in self.nodes}
        return root, max(len(shape)-1, 0), self.count

    def inspect(self, result, expected):
        mem = self.m.memory
        tag, root, height, length = struct.unpack('<4Q', mem.bytes_at(result, 32))
        check((tag, length), (2, expected[2]))
        for p, data in self.original.items():
            check(mem.bytes_at(p, 328), data)
        if not length:
            check(root, 0)
            return []
        check(height, expected[1])
        seen = set()
        keys = []

        def visit(p, depth, parent, index, source):
            check(p in seen, False)
            seen.add(p)
            check(self.sizes[p], 328 if depth else 232)
            check(mem.read(p, 8), parent)
            if parent:
                check(mem.read(p+228, 2), index)
            width = mem.read(p+230, 2)
            check(width, mem.read(source+230, 2))
            for i in range(width+1):
                if depth:
                    edge = 232+i*8
                    visit(mem.read(p+edge, 8), depth-1, p, i, mem.read(source+edge, 8))
                if i < width:
                    keys.append(mem.bytes_at(p+8+i*20, 20).hex())

        visit(root, height, 0, 0, expected[0])
        check((len(seen), len(keys)), (len(self.nodes), length))
        return keys

    def select_tree(self, shape, leader):
        self.reset()
        tree = self.seed(shape)
        mem = self.m.memory
        mem.put_bytes(e.NAMES, b'parent')
        mem.put_bytes(e.RECORDS, struct.pack('<7QdQ20s20sB7x', 2, *tree, 6, e.NAMES, 6,
                                            -0., 4, bytes([7])*20, bytes([3])*20, 0))
        mem.put_bytes(e.REQUEST, bytes([int(bool(leader))])+bytes([leader])*20)
        mem.write(e.CUTOFF, 8, 4)
        mem.put_bytes(e.ITER, struct.pack('<4Q', e.RECORDS, e.RECORDS+120, e.REQUEST, e.CUTOFF))
        self.m.run(e.COLLECT, {X.RDI:e.OUT, X.RSI:e.ITER})
        n = mem.read(e.OUT+16, 8)
        if not n:
            check(self.sizes, {})
            return f'{self.count} 0'
        keys = self.inspect(mem.read(e.OUT+8, 8), tree)
        return ' '.join([str(self.count), str(n), str(len(keys)), *keys])


if __name__ == '__main__':
    img = image()
    for a, size in [(e.COLLECT, 792), (e.NEXT, 542), (e.READ_SUBTREE_CLONE, 968)]:
        check(img.exact_fde(a), (a, a+size))
        print(hex(a), size)
    rows = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    print("rust trace", sha256(Path(sys.argv[1]).read_bytes()).hexdigest())
    r = TreeReader(img)
    for i, shape in enumerate(SHAPES):
        for j, leader in enumerate((0, 3, 4)):
            check(r.select_tree(shape, leader), rows[i*3+j])
        print(shape, r.count, len(r.nodes), 'cutoff, leader, rejection agree')
    check(len(rows), 18)
    for va, old, new in [(0x245ea0d, 20, 19), (0x245e930, 20, 19)]:
        check(r.m.read_code(va, 1), bytes([old]))
        changed = TreeReader(img, {va:new}).select_tree((11, 11), 3)
        check(changed != rows[13], True)
        print('rejected', hex(va), old, new, sha256(changed.encode()).hexdigest())
