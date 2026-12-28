"""Bound the B2 response at the real poll-to-decoder call."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'RE-012-i11360-live-connection-wire'))
import native as N
from native import X
require = N.CERT.require

LIMIT = 20_000_000
START, END = 0x5a6b791, 0x5a6b8ba
CALL = 0x5a6b8b5


def frame(body):
    return len(body).to_bytes(4, 'big') + b'\0' + body


def poll(image, wire):
    run = N.READER.Run(image, 'rpc', dict(time_header=True, desc='frame', limit=LIMIT))
    result = run.poll([('d', wire)], False)
    require(result['result'][0] == 'ok', result)
    mem = run.m.memory
    cap, ptr, size = [mem.read(N.READER.OUT+i, 8) for i in (0, 8, 16)]
    return cap, mem.bytes_at(ptr, size), result['reads']


def bridge(image, cap, body, adjacent, patches=None):
    n = N.Native(image, patches)
    m = n.m
    mem = m.memory
    sp, owner = X.STACK_TOP-0x800, N.BUMP-0x2000
    out = sp+0x2a0
    m.regs = [X.POISON]*16
    m.regs[X.RSP], m.regs[X.RBX], m.regs[X.R12] = sp, owner, N.VALUE
    for a, v in [(out, cap), (out+8, N.SRC), (out+16, len(body)),
                 (owner+0xa60, LIMIT), (owner+0xa38, N.CONFIG), (owner+0xa40, 0)]:
        mem.write(a, 8, v)
    for off in (0xab0, 0xcb0):
        mem.write(owner+off, 1, 0)
    mem.put_bytes(N.SRC, body+adjacent)
    pc = START
    seen = set()
    for _ in range(100000):
        if pc == END:
            break
        seen.add(pc)
        if pc == CALL:
            require(m.regs[X.RSI] == N.SRC and m.regs[X.RCX] == LIMIT, 'arguments')
            size = m.regs[X.RDX]
        if pc == N.RESPONSE_READ[2]:
            ctx = m.regs[X.RSI]
            require(mem.read(ctx+16,8) == N.SRC and mem.read(ctx+24,8) == size, 'slice')
        row = X.decode(m.read_code, pc)
        pc = m.step(row)
    require(pc == END and m.regs[X.RSP] == sp and set(N.RESPONSE_READ) <= seen, 'return')
    require(mem.read(out,8) == 5, 'RPC error')
    return size, n.error(out+8), seen


def main():
    image = X.load_image()
    head = bytes.fromhex((HERE.parent/'blob-canonical-wire/corrupt.tsv').read_text(encoding="utf-8").split()[0])
    follow = frame(bytes(3))
    require(len(head) == 109 and head[-1] == 255, 'fixture')
    visited = set()
    print('wire\tcapacity\treads\targument\terror\tunbounded')
    for k in range(11):
        wire = frame(head + bytes(range(k)))
        cap, body, reads = poll(image, wire)
        size, error, seen = bridge(image, cap, body, follow)
        visited.update(seen)
        require(size == 109+k and reads == [5,size], reads)
        require(error == ('integer:3:12' if k < 8 else 'integer:2:12'), error)
        wrong = bridge(image, cap+8, body+follow, b'')[1]
        require(wrong == 'integer:2:12', wrong)
        print((wire+follow).hex(), cap, ','.join(map(str, reads)), size, error, wrong, sep='\t')
    require(poll(image, follow)[1] == bytes(3), 'next')
    for start, end, digest in N.fde_rows(image, {0x5a6a640,0x5ab4390,*N.RESPONSE_READ}):
        print(hex(start),hex(end),digest,file=sys.stderr)
    for pc in sorted(visited | {0x5a6b78c}):
        if 0x5a6b78c <= pc < END or pc in (0x5860742,0x582127d):
            row = X.decode(lambda va,n: image.blob[image.offset(va):image.offset(va)+n],pc)
            print(hex(pc),image.blob[image.offset(pc):image.offset(pc)+row.size].hex(),row.op,hex(row.target or 0),file=sys.stderr)


if __name__ == '__main__':
    main()
