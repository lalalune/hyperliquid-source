#!/usr/bin/env python3
"""Read node #115 as data in tools/x86_115.py with synthetic books and hybrid maps."""
from collections import Counter
from hashlib import sha256
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/x86_115.py').is_file())
OLD = ROOT / 'research/work-items/RE-008-node115-begin-block-spot-dust-select/verify.py'
spec = importlib.util.spec_from_file_location('dust_115_select', OLD)
dust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dust)
x, require = dust.x, dust.require
PRICE_STEP = 0x37c5dd0
RELEASE = 0x38ff4b0
MAX_SIGNED_MAGNITUDE = 1 << 63


class WithBooks(dust.Dust):
    """The parent case builder supplies the remaining inputs and records panic sites."""

    visited = set()

    def __init__(self, image, synthetic=False, changes=None):
        self.track = not changes
        super().__init__(image, changes)
        self.synthetic = synthetic
        if not synthetic:
            del self.calls[dust.BEST]
        self.real = self.slots_real = dust.r.Real(image, self.slots.keys() | self.calls.keys())
        self.trace = Counter()

    def step(self, row):
        if self.track and dust.SELECT <= row.va < dust.SELECT + 2816:
            self.visited.add(row.va)
        if row.va in (dust.BEST, PRICE_STEP, 0x434f660, 0x15ed960, 0x162a9a0,
                      0x16290d0, 0x3ce4890, 0x3908620):
            self.trace[row.va] += 1
        if row.va == dust.BEST:
            i, rest = divmod(self.regs[x.RSI] - 0xa8 - self.book_base, dust.BOOK_ROW)
            require(not rest and 0 <= i < len(self.books), 'book index')
            self.read.append(i)
        return super().step(row)

    def add_books(self, tree):
        for i, pair in enumerate(self.books):
            for side, magnitude in enumerate(pair):
                addr = self.book_base + i * dust.BOOK_ROW + 0xa8 + side * 32
                require(0 <= magnitude <= MAX_SIGNED_MAGNITUDE - side, 'out of signed-key range')
                key = -magnitude if side == 0 else magnitude
                if not magnitude:
                    self.ring(addr)
                elif tree:
                    leaf = self.zero(0x5e8)
                    self.words(leaf + 0x588, key)
                    self.memory.write(leaf + 0x5e2, 2, 1)
                    self.words(addr, dust.LARGE, leaf, 0, 1)
                else:
                    # Two-slot deque with the sole level after an unused slot.
                    buf = self.zero(0x110)
                    self.words(buf + 0x88, key)
                    self.words(addr, 2, buf, 1, 1)
                actual = [k for k, _ in self.level_rows(addr)]
                require(actual == ([key] if magnitude else []), 'signed level construction')

    def add_tree(self, dest, rows, addresses=False):
        """Root with seven separators and eight nonempty leaves for 64 to 66 entries."""
        require(64 <= len(rows) <= 66, 'tree length')
        count = 7
        end = 0xe8 if addresses else 0x170
        root = self.zero(end + 12 * 8)
        count_offset = 0xe6 if addresses else 0x16a
        self.memory.write(root + count_offset, 2, count)
        self.words(dest, root, 1, len(rows))

        def put(node, i, record):
            if addresses:
                self.memory.put_bytes(node + 8 + 20 * i, record)
            else:
                token, amount, hold = record
                self.words(node + 8 + 8 * i, token)
                self.words(node + 0x60 + 24 * i, amount, hold, 0)

        cursor = iter(rows)
        n, extra = divmod(len(rows) - count, count + 1)
        for index in range(count + 1):
            leaf = self.zero(end)
            self.words(root + end + 8 * index, leaf)
            self.words(leaf, root)
            self.memory.write(leaf + count_offset - 2, 2, index)
            length = n + (index < extra)
            self.memory.write(leaf + count_offset, 2, length)
            for j in range(length):
                put(leaf, j, next(cursor))
            if index < count:
                put(root, index, next(cursor))
        require(next(cursor, None) is None, 'tree builder consumed all rows')

    def amounts(self, addr):
        if self.q(addr) != dust.LARGE:
            return [(self.q(a), self.q(a + 8)) for a in self.ring_rows(addr, 16)]
        values = []

        def walk(node, height):
            n = self.u(node + 0xba, 2)
            require(0 < n <= 11 and height <= 3, 'tree output shape')
            for i in range(n + 1):
                if height:
                    walk(self.q(node + 0xc0 + i * 8), height - 1)
                if i < n:
                    values.append((self.q(node + 8 + 8*i), self.q(node + 0x60 + 8*i)))
        walk(self.q(addr + 8), self.q(addr + 16))
        require(len(values) == self.q(addr + 24), 'tree output length')
        return values


def execute(image, case, *, synthetic=False, tree=False, deep=None, changes=None):
    w = WithBooks(image, synthetic, changes)
    out, env, _, row = dust.build(w, case)
    if not synthetic:
        w.add_books(tree)
    if deep is not None:
        w.words(row, dust.LARGE)
        w.add_tree(row + 8, case['balances'])
        opted = [bytes([v])*20 for v in range(0x70, 0x70+65)]
        if not deep:
            opted.remove(case['user'])
        w.add_tree(w.q(env) + 0x5c8, opted, addresses=True)
        require(w.address_set(w.q(env) + 0x5c8) == opted, 'opted-out tree')
    try:
        # As in the caller at 0x3915323 the address aliases row+0x58.
        w.call(dust.SELECT, (out, env, row + 0x58, row))
    except dust.Panic:
        return 'panic ' + w.panic, w.read, w.trace, 'panic'
    tag = w.q(out + 0x18)
    result, shape = 'none', 'absent'
    if tag != dust.NONE_TAG:
        require(w.b(out, 20) == case['user'], 'selected account')
        values = w.amounts(out + 0x18)
        result = 'dust ' + ','.join(f'{k}:{v}' for k, v in values)
        shape = 'tree' if tag == dust.LARGE else 'ring'
        w.call(RELEASE, (out + 0x18,))
    require(not w.live, 'no outstanding modeled allocations')
    require(set(w.stubbed) <= {'memcpy', 'memcmp', 'memset', 'alloc', 'free', 'realloc'}, 'imports')
    return result, w.read, w.trace, shape


def stress(image):
    for count, excluded in [(64, False), (65, False), (66, False), (65, True)]:
        case = dust.base(tokens=[(2, 8, [0], dust.DEP)] * (count + 1),
                         balances=[(t, 1000 + t, 0) for t in range(1, count + 1)])
        answer, books, trace, form = execute(image, case, tree=True, deep=excluded)
        expected = ','.join(f'{t}:{1000+t}' for t in range(1, count + 1))
        require(answer == ('none' if excluded else 'dust ' + expected), 'all output amounts')
        require(form == ('absent' if excluded else 'ring' if count == 64 else 'tree'), 'promotion')
        n = 0 if excluded else count
        require(books == [0] * n and trace[PRICE_STEP] == n*2 and trace[0x3ce4890] == n, 'visits')
        print(f'balance-tree count={count} excluded={excluded} result={form} '
              f'levels={trace[PRICE_STEP]} insertions={trace[0x3ce4890]} release_steps={trace[0x3908620]}')


def main():
    image = x.load_image()
    print('node', sha256(image.blob).hexdigest())
    lines, counts, visits = [], Counter(), Counter()
    for name, case in dust.cases():
        # The earlier fixture deliberately provides two prices above 2^63.
        # Only that fixture uses its original synthetic quote boundary.
        stub = name == 'mid-max'
        outcome, reads, trace, _ = execute(image, case, synthetic=stub)
        require(trace[dust.BEST] == (0 if stub else len(reads)), 'best price called')
        visits.update(trace)
        counts[outcome.split()[0]] += 1
        lines.append(dust.line(name, case, (outcome, reads)))
    vectors = ''.join(line + '\n' for line in lines).encode()
    require(vectors == dust.VECTORS.read_bytes(), 'fixture or trace mismatch')
    require(counts == {'dust': 53, 'none': 90, 'panic': 5}, 'outcomes')
    print('vectors', len(lines), sha256(vectors).hexdigest(), sorted(counts.items()))
    print('interpreted entries', [(hex(k), n) for k, n in sorted(visits.items())])
    stress(image)
    for amount, expected in [(2, 'none'), (3, 'dust 1:3')]:
        case = dust.base(tokens=[(0, 8, [0], dust.DEP)] * 2, balances=[(1, amount, 0)],
                         books=[(1 << 63, (1 << 63)-1)])
        for tree in (False, True):
            outcome, reads, trace, _ = execute(image, case, tree=tree)
            require((outcome, reads, trace[PRICE_STEP]) == (expected, [0], 2 if tree else 0), 'signed extremes')
            print(f'signed-limits tree={tree} amount={amount} result={outcome}')
    all_rows = x.decode_range(image, dust.SELECT, dust.SELECT + 2816)
    complete = {r.va for r in all_rows}
    require(len(complete) == 616 and WithBooks.visited <= complete, 'instruction extents')
    outside = sorted(complete - WithBooks.visited)
    print('filter instructions visited', len(WithBooks.visited), 'of', len(all_rows))
    print('unvisited offsets', ' '.join(f'{v - dust.SELECT:x}' for v in outside))
    baseline = {line.split('\t')[0]: line for line in lines}
    cases = dict(dust.cases())
    for va, name, expect in dust.CONTROLS:
        case = cases[name]
        result = execute(image, case, changes=dust.flip(va, image))[:2]
        effect = 'same' if dust.line(name, case, result) == baseline[name] else 'differs'
        print(f'control {va:#x} {name} {effect} result={result[0]}')
        require(expect == effect, 'branch control')


if __name__ == '__main__':
    main()
