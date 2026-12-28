"""#3912. Interpret the BB.i arm with ring inputs and inspect ring and tree outputs."""
import hashlib
import sys

from contract import HERE, H, LAYOUTS, MAX, OUT, S, SHA, S_SIZE, VOTE, Contract, require, words, x

LIMIT = MAX // 20
OLD = [(1, 10), (3, 1)]
CASES = [
    ([], []), ([], [(1, 0)]), ([], [(1, 1)]), (OLD, []),
    *[(OLD, [(1, amount)]) for amount in [0, 1, 9, 10, 11, LIMIT-1, LIMIT, LIMIT+1, MAX]],
    (OLD, [(0, 0), (2, 3), (3, 1), (4, 0), (255, 2)]),
    (OLD, [(1, 7), (2, MAX)]), (OLD, [(1, 0), (2, LIMIT)]),
    (OLD, [(0, 2), (1, 9), (3, LIMIT+1)]), (OLD, [(0, 2), (1, LIMIT-1), (2, LIMIT)]),
    ([(5, MAX)], [(5, LIMIT-1)]),
    *[([(0, 500), (2, 600)], [(i, i+1) for i in range(n)]) for n in [11, 64, 65, 128]],
    (OLD, [(i, i+1) for i in range(65)] + [(80, LIMIT)]),
]


def show(entries):
    return ','.join(f'{k}={v}' for k, v in entries) or '-'


class Held(Contract):
    def ring(self, pairs, wrap):
        if not pairs:
            return words(0, 8, 0, 0)
        rows = [bytes([k])*20 + bytes(4) + words(v) for k, v in pairs]
        head = len(rows)-1 if wrap else 0
        return words(len(rows), self.alloc_bytes(b''.join(rows[-head:] + rows[:-head])), head, len(rows))

    def values(self, off):
        m = self.memory
        cap, buf, head, length = [m.read(off+i*8, 8) for i in range(4)]
        seen = set()

        def row(addr, amount):
            key = m.bytes_at(addr, 20)
            require(key == key[:1]*20, 'changed key')
            return key[0], m.read(amount, 8)

        def tree(node, height):
            require(node not in seen and height <= 2, 'malformed tree')
            seen.add(node)
            n = m.read(node+0x13e, 2)
            require(0 < n <= 11, 'tree size')
            for i in range(n+1):
                if height:
                    yield from tree(m.read(node+0x140+i*8, 8), height-1)
                if i < n:
                    yield row(node+0x60+i*20, node+8+i*8)

        if cap == 1 << 63:
            entries = list(tree(buf, head))
            form = f'tree{head}'
        else:
            require(length <= cap and (not cap or head < cap), 'ring size')
            entries = []
            for i in range(length):
                ptr = buf + ((head+i) % cap)*32
                entries.append(row(ptr, ptr+24))
            form = 'ring'
        require(len(entries) == length and entries == sorted(dict(entries).items()), 'map order')
        return show(entries), form

    def subtract(self, label, case, wrap=False, vote=VOTE):
        self.begin()
        self.seen.clear()
        self.reports = []
        m = self.memory
        off = 0x42f0 if label == 'C' else 0x3780
        data = bytearray(S_SIZE)
        data[off:off+32] = self.ring(case[0], wrap)
        data[off+0x5a] = int(wrap)
        m.put_bytes(S, bytes(data))
        m.put_bytes(vote, words(95) + self.ring(case[1], wrap))
        m.put_bytes(OUT, bytes(0x70))
        self.run(LAYOUTS[label][0], {x.RDI: OUT, x.RSI: vote, x.RDX: S})
        status = m.read(OUT, 2)
        require(status in (0x1a2, 0x154), status)
        new = bytearray(m.bytes_at(S, S_SIZE))
        if status == 0x1a2:
            data[off:off+32] = new[off:off+32]
        require(data == new, 'other state')
        values, form = self.values(S + off)
        require(set(self.reports) <= {'HoldSub'}, self.reports)
        return f'{status:x}', m.read(OUT+8, 8), values, form, len(self.reports)


def main():
    image = x.load_image(expected=SHA)
    rig = Held(image)
    print(SHA)
    rows = ['old\tinput\tstatus\tword_A\tword_B\tword_C\tnew\tform\tunderflows']
    for case in CASES:
        a, b, c = [rig.subtract(label, case) for label in LAYOUTS]
        require([a, b, c] == [rig.subtract(label, case, True) for label in LAYOUTS], 'ring wrap')
        require(a[0] == b[0] == c[0] and a[2:] == b[2:] == c[2:], 'layouts')
        rows.append('\t'.join(map(str, [*map(show, case), a[0], a[1], b[1], c[1], *a[2:]])))
    raw = ('\n'.join(rows) + '\n').encode()
    dst = HERE / 'held.tsv'
    if sys.argv[1:] == ['--write']:
        dst.write_bytes(raw)
    require(dst.read_bytes() == raw, 'held results')
    print(len(CASES), 'inputs', len(CASES)*6, 'votes', hashlib.sha256(raw).hexdigest())
    for label in LAYOUTS:
        case = (OLD, [(1, LIMIT)])
        a = rig.subtract(label, case)
        b = rig.subtract(label, case, vote=VOTE+0x200)
        require(a[0] == b[0] == '154' and ((a[1], b[1]) == (VOTE, VOTE+0x200) if label == 'A'
                else a[1] == b[1] == 0x111111111111110c), label)
        print(label, 'first invalid word', hex(a[1]), hex(b[1]))
    for at, width, amount in [(0x28d581c, 6, 10), (0x28d67f4, 2, 9)]:
        branch, = H.jcc_sites(image, at, at+width)
        changed = Held(image, H.flip(image, branch))
        case = OLD, [(1, amount)]
        require(changed.subtract('A', case) != rig.subtract('A', case), hex(at))
        print(hex(at), 'branch inversion detected')


if __name__ == '__main__':
    main()
