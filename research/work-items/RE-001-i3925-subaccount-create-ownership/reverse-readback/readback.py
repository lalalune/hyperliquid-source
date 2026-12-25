"""RE-010 #3925. Interpret both readers over the post-insertion heap. MIT."""
import hashlib
import sys
from pathlib import Path

base = Path(__file__).resolve().parent.parent / 'reverse-insert'
sys.path.insert(0, str(base))
from replay import Insert, SHA, T, M, ROW, CTRL, H, KEY, OWNER, OLD, x, check

INPUT, OUT = T + 9000, T + 9100
GET, HAS, FIND = 0x366af60, 0x366b040, 0x3ed25b0


class Bounds(Exception):
    pass


class Reader(x.Machine):
    def __init__(self, writer, patch=None):
        super().__init__(writer.image, patch)
        self.memory = writer.memory
        self.real = {FIND}
        self.calls[0x4717440] = self.fixed_hash
        self.hashes = 0
        self.indices = []

    def fixed_hash(self, m):
        check((m.regs[x.RDI], m.regs[x.RSI]) == (3, 4), 'seeds')
        check(m.regs[x.RDX] == INPUT, 'child pointer')
        self.hashes += 1
        m.regs[x.RAX] = H

    def step(self, row):
        if row.va == 0x3ed26bf:
            raise Bounds(self.regs[x.RDI], self.regs[x.RSI], self.regs[x.RDX])
        if row.va == 0x3ed2623:
            self.indices.append(self.regs[x.RDI])
        return super().step(row)

    def query(self, label, key, owner, indices, broken=False):
        m = self.memory
        m.put_bytes(INPUT, key)
        m.put_bytes(OUT, b'?'*24)
        state = m.bytes_at(T, INPUT-T)
        start = self.hashes
        for entry, args in [(HAS, {x.RDI:T, x.RSI:INPUT}),
                            (GET, {x.RDI:OUT, x.RSI:T, x.RDX:INPUT})]:
            self.indices.clear()
            try:
                result = self.run(entry, args)
            except Bounds as exc:
                check(broken and exc.args == (3, 3, 0x647a850), 'unexpected bounds')
                result = None
            check(self.indices == indices, 'candidate sequence')
            check(m.bytes_at(T, INPUT-T) == state and m.bytes_at(INPUT, 20) == key, 'state')
            if broken:
                check(result is None and m.bytes_at(OUT,24) == b'?'*24, 'bounds')
            elif entry == HAS:
                check(result & 255 == int(owner is not None), 'membership')
            else:
                payload = b'\0'+b'?'*20 if owner is None else b'\1'+owner
                check(result == OUT and m.bytes_at(OUT,24) == payload+b'???', 'master')
        check(self.hashes == start+2, 'hash calls')
        print(label, key.hex(), self.indices, 'bounds' if broken else 'normal', m.bytes_at(OUT,24).hex())


def main():
    image = x.load_image(expected=SHA)
    print(SHA, sys.version.split()[0])
    for va in (GET, HAS, FIND):
        a, b = image.exact_fde(va)
        print(hex(a), hex(b), hashlib.sha256(image.blob[image.offset(a):image.offset(a)+b-a]).hexdigest())
    writer = Insert(image)
    reader = Reader(writer)
    writer.case()
    reader.query('replaced', KEY, OWNER, [0,1])
    for i in range(20):
        writer.case(i)
        other = bytearray(KEY)
        other[i] ^= 1
        reader.query('wrapped', KEY, OWNER, [0,1,2])
        reader.query('prior', bytes(other), OLD, [0,1])
        other[i] ^= 3
        reader.query('absent', bytes(other), None, [0,1,2])
    m = writer.memory
    # The wrapped bucket has two control bytes and one index.
    m.write(CTRL, 1, 255)
    reader.query('primary-only-cleared', KEY, OWNER, [0,1,2])
    m.write(CTRL, 1, H >> 57)
    m.write(CTRL+32, 1, 255)
    reader.query('mirror-only-cleared', KEY, None, [0,1])
    m.write(CTRL+32, 1, H >> 57)
    m.write(CTRL-8, 8, 3)
    reader.query('out-of-range', KEY, None, [0,1,3], True)
    m.write(CTRL-8, 8, 2)
    m.write(ROW+96, 8, 0)
    reader.query('stored-hash-zero', KEY, OWNER, [0,1,2])
    # Expand the synthetic table. Fill the first SIMD group and move
    # the appended index to the first lane of the second group.
    m.write(ROW+96, 8, H)
    m.write(M, 8, 17)
    m.write(M+16, 8, 17)
    m.write(M+40, 8, 11)
    m.write(M+48, 8, 17)
    for slot in range(15):
        index = 2 if slot == 14 else slot+3
        m.write(CTRL-8*(slot+1), 8, index)
        m.write(CTRL+slot, 1, H >> 57)
        m.write(CTRL+32+slot, 1, H >> 57)
        if index != 2:
            m.write(ROW+48*index, 8, H)
            m.put_bytes(ROW+48*index+8, bytes([100+index])*40)
    order = [0,1,*range(3,17),2]
    reader.query('second-group', KEY, OWNER, order)
    reader.query('second-group-miss', bytes([255])*20, None, order)
    m.write(CTRL+32, 1, 128)
    reader.query('deleted-lane', KEY, OWNER, order[:2]+order[3:])
    m.write(CTRL+32, 1, 255)
    reader.query('empty-lane', KEY, None, order[:2]+order[3:-1])
    print('visited', ' '.join(hex(a) for a in sorted(reader.seen)))
    writer.case(19)
    for addr, before, after, reason in [
            (0x3ed2638,4,3,'membership'), (0x3ed2653,24,23,'membership'),
            (0x366aff4,4,3,'master'), (0x366aff8,44,43,'master'),
            (0x366b001,28,27,'master'), (0x366b0ba,1,0,'membership')]:
        check(reader.read_code(addr,1)[0] == before, 'anchor')
        try:
            Reader(writer,{addr:after}).query('mutant', KEY, OWNER, [0,1,2])
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print(f'rejected {addr:#x} {before:02x}->{after:02x} {reason}')
        else:
            raise ValueError('survived')


if __name__ == '__main__':
    main()
