"""Join the actual builder and filtered collector over the same synthetic cache."""
import struct
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'parent-tree-read'))
from replay import TreeReader, X, check, e, image


class Batch(TreeReader):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        del self.m.calls[e.BUILD_SUBTREE_CLONE]
        self.m.real |= {e.BUILD_SUBTREE_CLONE}

    def produce(self, now, leader):
        cutoff = self.cutoff((1970, 1, now//1000, (now%1000)*10**6))
        tree = self.seed((1, 5))
        mem = self.m.memory
        dates = [(1969, 365, 86399, 999999999)] + [
            (1970, 1, 0, frac) for frac in (0, 999999, 1000000, 1999999, 2000000)]
        for i, (date, equity) in enumerate(zip(dates, (5, -15, 2**53+1, -2**63, 2**63-1, 0))):
            self.equity = equity
            mem.put_bytes(e.NAMES, f'row{i}'.encode())
            mem.put_bytes(e.VALUE, struct.pack('<7Q', 2, *tree, 4, e.NAMES, 4))
            year, day, sec, frac = date
            mem.put_bytes(e.VALUE+128, struct.pack('<III20s20sB', e.date_word(year, day), sec, frac,
                                                  bytes([i])*20, bytes([i%2])*20, i%2))
            dest = e.RECORDS + i*120
            check(self.m.run(e.BUILDER, {X.RDI:dest, X.RSI:e.VALUE, X.RDX:e.CONTEXT}), dest)
            self.inspect(dest, tree)
        check(self.equity_args, [(e.VALUE, e.CONTEXT)]*6)
        before = {p:mem.bytes_at(p, size) for p, size in self.sizes.items()}
        cache = mem.bytes_at(e.RECORDS, 720)
        mem.put_bytes(e.REQUEST, bytes([int(leader >= 0)]) + bytes([max(leader, 0)])*20)
        mem.write(e.CUTOFF, 8, cutoff)
        mem.put_bytes(e.ITER, struct.pack('<4Q', e.RECORDS, e.RECORDS+720, e.REQUEST, e.CUTOFF))
        self.m.run(e.COLLECT, {X.RDI:e.OUT, X.RSI:e.ITER})
        check(mem.bytes_at(e.RECORDS, 720), cache)
        for p, data in before.items():
            check(mem.bytes_at(p, len(data)), data)
            del self.sizes[p]  # inspect now only accepts fresh allocations
        cap, ptr, n = struct.unpack('<3Q', mem.bytes_at(e.OUT, 24))
        check(self.moves, [(480, 960)] if n > 4 else [])
        fields = [str(cutoff), str(n), str(cap)]
        for k in range(n):
            row = ptr+k*120
            keys = self.inspect(row, tree)
            nameptr = mem.read(row+40, 8)
            check(self.sizes[nameptr], 4)
            name = mem.bytes_at(nameptr, mem.read(row+48, 8)).decode()
            i = int(name[3:])
            check(mem.bytes_at(row+72, 40), bytes([i])*20 + bytes([i%2])*20)
            fields.append(f'{name}:{mem.read(row+64, 8)}:{mem.read(row+56, 8):016x}:'
                          f'{mem.read(row+112, 1)}:{len(keys)}' + ''.join(keys))
        return ' '.join(fields)


if __name__ == '__main__':
    img = image()
    for a, size in [(e.BUILDER,582), (e.BUILD_SUBTREE_CLONE,968), (e.READ_SUBTREE_CLONE,968),
                    (e.COLLECT,792), (e.NEXT,542), (e.GROW,142), (0x231dc90,233)]:
        check(img.exact_fde(a), (a,a+size))
        p = img.offset(a)
        print(hex(a), size, sha256(img.blob[p:p+size]).hexdigest())
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows), 15)
    r = Batch(img)
    for i, row in enumerate(rows):
        observed = r.produce(7199999+i//3, i%3-1)
        check(observed, row)
        print(i, ' '.join(token.rsplit(':', 1)[0]
                          for token in row.split()), sha256(row.encode()).hexdigest())
    for va, old, new in [(0x2f0c0cd,20,19), (0x29696cb,0,1), (0x2ed7a4e,0x5e,0x59)]:
        check(r.m.read_code(va, 1), bytes([old]))
        changed = Batch(img, {va:new}).produce(7200001, -1)
        check(changed != rows[6], True)
        print('rejected', hex(va), old, new, sha256(changed.encode()).hexdigest())
