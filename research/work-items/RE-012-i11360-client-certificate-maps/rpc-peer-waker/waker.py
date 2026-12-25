"""Follow registration after the peer wheel unlock, with synthetic callbacks."""
from pathlib import Path
import sys
import subprocess

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'rpc-peer-wheel'))
from wheel import X, TIMER, SITES, inputs, prefix, suspend, ticks, enqueue, RETURN, run, require, native
from suspend import N

REGISTER = 0x5ce91b0
AFTER = 0x5cf2e9a
W = TIMER+64
CTX = N.VALUE+128
ARG = X.HEAP_BASE+0x330000
TABLE = ARG+64


def setup(row,saved,elapsed,seen):
    m,end = suspend(*row,saved,set())
    mem = m.memory
    mem.write(CTX,8,ARG)
    mem.write(ARG,8,TABLE)
    mem.write(ARG+8,8,41)
    tick = ticks(m,end,(0,0),set())
    enqueue(m,tick if elapsed else 0,set())
    m.real |= {REGISTER}
    mem.statics[0x64e0518] = REGISTER
    return m


def register(m,state,old,race,seen):
    mem,r = m.memory,m.regs
    run(m,RETURN,{REGISTER},seen)
    require((r[X.RDI],r[X.RSI]) == (W,ARG),'register args')
    require((mem.read(W,8),mem.read(W+16,8)) == (0,0),'initial slot')
    mem.write(W+16,8,state)
    if old:
        mem.write(W,8,TABLE)
        mem.write(W+8,8,17)
    events = []
    def callback(k):
        def event(vm):
            events.append(f'{k}.{r[X.RDI]}')
            if k == 0:
                require(mem.read(W+16,8)==1,'held')
                if race:
                    mem.write(W+16,8,3)
                r[X.RAX] = TABLE
        return event
    for k in range(4):
        addr = TABLE+128+8*k
        mem.write(TABLE+8*k,8,addr)
        m.slots[addr] = callback(k)
    pc = run(m,REGISTER,{AFTER,0x5ce91e6},seen)
    if pc != AFTER:
        # Host callback shim poisons caller-saved RDX. Supply second clone word.
        r[X.RDX] = 42
        run(m,pc,{AFTER},seen)
    ptr = mem.read(W,8)
    require(ptr in (0,TABLE),'vtable')
    return (mem.read(W+16,8),mem.read(W+8,8) if ptr else 0,','.join(events) or '-')


def main():
    image = X.load_image()
    require(image.relative()[0x64e0518]==REGISTER,'RELA')
    saved = prefix(image,SITES[1],set())
    seen,rows = set(),[]
    for row in inputs(image):
        cases = [(0,0,0)]
        if row[0]==0:
            cases += [(s,o,0) for s in (1,2,3,255) for o in (0,1)]
            cases += [(0,1,0),(0,0,1),(0,1,1)]
        for case in cases:
            result = register(setup(row,saved,False,seen),*case,seen)
            print(row[0],row[2],*case,*result)
            rows.append((case,' '.join(map(str,result))))
    require(len(rows)==47,'count')
    data = ''.join('%d %d %d\n'%case for case,_ in rows)
    actual = subprocess.check_output([sys.argv[1]],input=data,text=True).splitlines()
    require(actual==[out for _,out in rows],'Rust comparison')
    native(image,{image.fde(a)[0] for a in seen},seen)


if __name__ == '__main__':
    main()
