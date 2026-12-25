"""Carry the failed peer refresh through budget suspension and re-entry."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-peer-deadline'))
import deadline as d
from deadline import X, N, BASE, CALLER, SITES, prefix, inputs, native, require

POLL, YIELD = 0x5cf2d30, 0x5cf3b90
TIMER = BASE+0x2c8
FIELDS = (0x1a5,0x1250,0x2a8,0x340,0x338)
TABLES = (0x939ab4,0x939b60,0x939b70,0x939b88,0x938f64)
TAGS = (3,3,5,3,3)


def run(m, pc, stops, seen):
    for _ in range(180):
        if pc in stops:
            return pc
        seen.add(pc)
        pc = m.step(X.decode(m.read_code, pc))
    raise AssertionError(hex(pc))


def suspend(i, args, error, saved, seen):
    n = d.prepare(i,args,error,saved,set())
    with patch.object(d,'prepare',return_value=n):
        _, parity, end = d.case(i,args,error,saved,set())
    m = n.m
    mem, r = m.memory, m.regs
    m.real |= {POLL}
    mem.statics.update({0x64e0858:POLL,0x64e0520:YIELD})
    for slot, field in [(8,0x2a8),(32,0x1250)]:
        mem.write(CALLER+slot,8,BASE+field)
    mem.write(N.VALUE,8,N.VALUE+64)
    calls = []

    def wake(vm):
        require((r[X.RDI],r[X.RSI]) == (N.VALUE+64,0x64c6648),'yield arguments')
        calls.append('yield')
        r[X.RAX] = 0

    m.slots[YIELD] = wake
    run(m,0x5a2f8f6,{0x5cf2d4b},seen)
    require((r[X.R14],r[X.RSI]) == (TIMER,N.VALUE+64),'poll arguments')
    require((mem.read(TIMER+96,8),mem.read(TIMER+104,4)) == end,'deadline')
    before = mem.bytes_at(TIMER,112)
    # Initialized TLS, budget word Some(0). Skip FS reads only.
    seen.update((0x5cf2d4b,0x5cf2d57,0x5cf2d85))
    r[X.RBX] = N.VALUE+0x1130
    run(m,0x5cf2d54,{0x5cf2d57},seen)
    r[X.RAX] = 1
    run(m,0x5cf2d5d,{0x5cf2d85},seen)
    r[X.RBP] = 1
    run(m,0x5cf2d8b,{0x5a888d2},seen)
    require(calls == ['yield'] and r[X.RAX]&255 == 1,'suspend')
    require(tuple(mem.read(BASE+k,1) for k in FIELDS) == TAGS,'state')
    require(r[X.RSP] == CALLER+0x3fa8,'frame')
    r[X.RDI],r[X.RSI] = BASE,N.VALUE+128
    run(m,0x5a82670,{POLL},seen)
    require((r[X.RDI],r[X.RSI]) == (TIMER,N.VALUE+128),'repoll')
    require(mem.bytes_at(TIMER,112) == before,'timer changed')
    return m,end


def main():
    image = X.load_image()
    for a,v in [(0x64e0858,POLL),(0x64e0520,YIELD)]:
        require(image.relative()[a] == v,'slot')
        print(hex(a),hex(v),file=sys.stderr)
    for a,k in zip(TABLES,TAGS):
        print(hex(a),k,image.blob[image.offset(a)+4*k:image.offset(a)+4*k+4].hex(),file=sys.stderr)
    saved = prefix(image,SITES[1],set())
    seen = set()
    for i,args,error in inputs(image):
        m,end = suspend(i,args,error,saved,seen)
        print(i,error,end,TAGS,'same timer, fresh context')
        if i == 1:
            for k,stop in [(1,0x5a2f9e8),(2,0x5a2f9db)]:
                m.memory.write(BASE+0x338,1,k)
                m.regs[X.RDI],m.regs[X.RSI] = BASE+0x2c0,N.VALUE
                require(run(m,d.DELAY,{stop,POLL},seen) == stop,'corrupt state')
                print('inner',k,hex(stop))
    require(i == 35,'count')
    native(image,{image.fde(a)[0] for a in seen},seen)


if __name__ == '__main__':
    main()
