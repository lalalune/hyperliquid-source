"""Interpret the diagnostic release and peer refresh deadline stores."""
from pathlib import Path
import sys
import struct

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'rpc-peer-warning'))
from warning import X, N, BASE, CALLER, SITES, prefix, prepare, inputs, native, require

DROP, DELAY, BUILD = 0x5a4b050, 0x5a2f760, 0x5cf2150
SOURCE = 0x64b81a8
SLOTS = {0x64df4a0:N.FREE, 0x64e13a0:BUILD, 0x64e0848:0x5cf2b50, 0x64e0ae8:0x5c9b830}


def case(i, args, error, saved, seen, mode='normal'):
    n = prepare(i, args, error, saved, set())
    m = n.m
    mem, r = m.memory, m.regs
    m.real |= {DROP, DELAY, BUILD}
    mem.statics.update(SLOTS)
    ptr = mem.read(CALLER+0x50, 8)
    require(n.live[ptr] == 88, 'owner')
    before = dict(n.live)
    before.pop(ptr)
    if mode == 'capacity':
        mem.write(CALLER+0x48, 8, 87)
    mem.write(BASE+0x338, 1, 0xaa)
    mem.write(BASE+0x340, 1, 0xbb)
    mem.write(CALLER, 8, N.VALUE)
    calls = []
    parity = i % 2
    now = [(0,0), (11,999999999), (2**63-6,1)][i%3]
    if mode == 'overflow':
        now = (2**63-5, 0)

    def printer(vm):
        calls.append('print')

    def clock(vm):
        require(r[X.RDI] == 1, 'clock')
        calls.append('clock')
        mem.write(r[X.RSI], 8, now[0])
        mem.write(r[X.RSI]+8, 8, now[1])
        r[X.RAX] = 0

    def context(vm):
        require(r[X.RDI] == SOURCE, 'location')
        calls.append('context')
        r[X.RAX], r[X.RDX] = parity, N.CONFIG
        vm.keep_rdx = True
        for k in (0,1):
            mem.write(N.CONFIG+[0x240,0x160][k]+0x90, 4,
                      10**9 if k != parity or mode == 'sentinel' else 0)

    m.slots[SLOTS[0x64e0ae8]] = printer
    m.slots[mem.statics[0x64e1248]] = clock
    m.slots[SLOTS[0x64e0848]] = context
    pc = 0x5a865e4
    out = None
    for _ in range(350):
        if pc in (0x5cf21b1, 0x5cf2289, 0x5a2f8f6):
            break
        if pc == 0x5a4b09e:
            require((r[X.RDI],r[X.RDX]) == (ptr,0), 'free pointer')
            if mode == 'capacity':
                require(r[X.RSI] == 87 and n.live[ptr] == 88, 'capacity mismatch')
                return '87/88 before free'
            require(r[X.RSI] == 88, 'size')
        if pc == DELAY:
            require(n.live == before and n.frees[-1] == 88, 'release')
            require((r[X.RDI],r[X.RSI]) == (BASE+0x2c0,N.VALUE), 'delay args')
            require(mem.bytes_at(BASE+0x2b0,24) == struct.pack('<ddd',5,5,5), 'constants')
            require(all(mem.read(BASE+k,1)==0 for k in (0x338,0x340)), 'states')
            if mode == 'fraction':
                mem.put_bytes(BASE+0x2c0, struct.pack('<d',5.25))
        if pc == BUILD:
            out = r[X.RDI]
            require((r[X.RSI],r[X.RDX],r[X.RCX]) ==
                    (5,250000000 if mode == 'fraction' else 0,SOURCE), 'duration')
        seen.add(pc)
        pc = m.step(X.decode(m.read_code,pc))
    require(out is not None, 'builder')
    if mode in ('overflow','sentinel'):
        require(pc == (0x5cf21b1 if mode == 'overflow' else 0x5cf2289), hex(pc))
        return hex(pc)
    require(pc == 0x5a2f8f6 and r[X.RAX] == out, hex(pc))
    require(calls == ['print','clock','context'], calls)
    sec, ns = divmod(now[1]+(250000000 if mode == 'fraction' else 0),10**9)
    result = (mem.read(out+0x60,8),mem.read(out+0x68,4))
    require(result == (now[0]+5+sec, ns), result)
    require([mem.read(out+k,8) for k in (0,8,16)] == [parity,N.CONFIG,2], 'fields')
    return (now, parity, result)


def main():
    image = X.load_image()
    rel = image.relative()
    for a, v in SLOTS.items():
        require(rel[a] == v, hex(a))
        print(hex(a),hex(v),file=sys.stderr)
    require(image.location(SOURCE,rel) == ('base/src/lu.rs',75,5), 'location')
    for a,size in [(0x4536e0,16),(0x4593d0,8),(0x93933c,4),(0x938f64,4),(SOURCE,24)]:
        print(hex(a),image.blob[image.offset(a):image.offset(a)+size].hex(),file=sys.stderr)
    seen = set()
    saved = prefix(image,SITES[1],set())
    for i,args,error in inputs(image):
        print(i,error,case(i,args,error,saved,seen))
        if i == 1:
            for mode in ('capacity','fraction','overflow','sentinel'):
                print(mode,case(i,args,error,saved,seen,mode))
    require(i == 35, 'count')
    native(image,{image.fde(a)[0] for a in seen},seen)


if __name__ == '__main__':
    main()
