# SPDX-License-Identifier: MIT
"""Static vault payload release with a populated, stable parking table."""
from hashlib import sha256
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'payload-reader-lifetime'))
from read import LOCK, X, check, fragment, join, ready, target

WAKE = 0x5bb2110
TABLE = X.HEAP_BASE + 0x300000
BASE = TABLE + 0x1000
NODE = BASE + 0x2000
KEY = LOCK | 1
SLOTS = {0x64e0fe8: WAKE, 0x64ec148: 0x64fff28, 0x64ec150: 0x5bb66b0, 0x64ec158: 0x5bb6400}


def prepare():
    img = target()
    join.bounds(img, [(WAKE, 0x5bb2436)])
    for slot, addr in SLOTS.items():
        check(img.relative()[slot], addr)
        print('relative', hex(slot), hex(addr))
    return img


def trial(img, i, initial, keys, changes=None, trace=False, match=None):
    path = ready.PATHS[0]
    visits = []
    bits = 4
    index = ((KEY * 0x9e3779b97f4a7c15) % 2**64) >> (64-bits)
    bucket = BASE + 64*index
    nodes = [NODE+64*j for j in range(len(keys))]

    def run(m, start, stop):
        mem = m.memory
        reg = m.regs
        if start == ready.PAYLOAD:
            check(mem.read(LOCK, 8), 16)
            mem.write(LOCK, 8, initial)
            fragment(m, start, path[0])
            check(mem.read(LOCK, 8), initial+16)
            return
        if start != 0x2a4a8a4:
            return fragment(m, start, stop)
        check(m.read_code(path[2], 5), bytes.fromhex('f0480fc107'))
        check((reg[X.RDI], reg[X.RAX]), (LOCK, 2**64-16))
        old = mem.read(LOCK, 8)
        check(old, initial+16)
        staged = mem.bytes_at(reg[X.RSP]+0x70, 24)
        mem.write(LOCK, 8, old+reg[X.RAX])
        reg[X.RAX] = old
        m.real |= {WAKE}
        mem.statics.update(SLOTS)
        mem.statics[0x64fff28] = TABLE
        mem.write(TABLE, 8, BASE)
        mem.write(TABLE+8, 8, 1 << bits)
        mem.write(TABLE+24, 4, bits)
        mem.write(bucket, 8, 0)
        mem.write(bucket+8, 8, nodes[0] if nodes else 0)
        mem.write(bucket+16, 8, nodes[-1] if nodes else 0)
        for j, node in enumerate(nodes):
            mem.write(node, 8, keys[j])
            mem.write(node+8, 8, (nodes+[0])[j+1])
            mem.write(node+16, 8, 123)
            mem.write(node+32, 4, 1)
        before = mem.bytes_at(BASE, NODE-BASE+64*len(nodes))
        pc = 0x2a4a6ec
        for _ in range(300):
            if pc == 0x2a4a6fe:
                break
            if pc == WAKE:
                visits.append(reg[X.RDI])
                check(mem.read(LOCK, 8), initial)
            if pc == 0x5bb2195:
                check((reg[X.R12], reg[X.R14]), (KEY, bucket))
            if pc == 0x5bb219d:
                check(reg[X.R14], bucket)
                check(mem.read(bucket, 8), 1)
            if pc in (0x5bb23ae, 0x5bb235f):
                check(m.read_code(pc, 5), bytes.fromhex('f0490fc106'))
                check((reg[X.R14], reg[X.RAX]), (bucket, 2**64-1))
                check(mem.read(bucket, 8), 1)
                mem.write(bucket, 8, 0)
                reg[X.RAX] = 1
                nxt = pc+5
            elif match and pc in match.hooks:
                nxt = match.step(m, pc)
            else:
                nxt = m.step(X.decode(m.read_code, pc))
            if trace:
                n = 5 if pc in (0x5bb23ae, 0x5bb235f) else X.decode(m.read_code, pc).size
                print(hex(pc), m.read_code(pc, n).hex(), hex(nxt))
            pc = nxt
        check(pc, 0x2a4a6fe)
        check(visits, [LOCK] if initial in (2, 3, 6, 7) else [])
        check(mem.read(LOCK, 8), initial & ~2 if visits else initial)
        after = mem.bytes_at(BASE, len(before))
        if match:
            match.verify(before, after, nodes, bucket)
        else:
            check(after == before, True)
        fragment(m, pc, start)
        check(mem.bytes_at(reg[X.RSP]+0x70, 24), staged)
        fragment(m, start, stop)

    with patch.object(join, 'fragment', run):
        result = join.query(img, path, i, 17, changes)
    check(len(visits), int(initial < 16))
    return result


if __name__ == '__main__':
    img = prepare()
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows), 15)
    for word, keys in [(2, []), (3, [LOCK]), (6, [LOCK, KEY+16]), (7, [LOCK]), (18, [KEY])]:
        for i, row in enumerate(rows):
            value = trial(img, i, word, keys, trace=word == 6 and i == 0)
            check(value, row)
            print('case', word, len(keys), i, sha256(value.encode()).hexdigest())
    for va, old, new in [(0x2a4a6f9, 0x84, 0x85), (0x5bb2124, 1, 0),
                         (0x5bb218e, 6, 5), (0x5bb23a6, 253, 254)]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            trial(img, 0, 6, [LOCK, KEY+16], {va: new})
        except ValueError as exc:
            print('rejected', hex(va), old, new, str(exc)[:100])
        else:
            raise AssertionError('mutation passed')
