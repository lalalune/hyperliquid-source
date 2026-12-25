"""Follow the resumed peer timer through the tick conversion tail jump."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'rpc-peer-suspend'))
from suspend import X, N, POLL, TIMER, SITES, prefix, inputs, require, native, suspend, run

QUEUE = 0x5cea7c0
LIMIT = (1<<64)-3
MAX = (1<<63)-1


def ticks(m, end, origin, seen, stop=QUEUE):
    r,mem = m.regs,m.memory
    m.real |= {0x5cf1d70,0x5cead40,0x5c84210}
    tag = mem.read(TIMER,8)
    ctx = N.CONFIG + (0x160 if tag else 0x240)
    mem.write(ctx+0x88,8,origin[0])
    mem.write(ctx+0x90,4,origin[1])
    mem.write(N.CONFIG,8,7)
    mem.write(TIMER+96,8,end[0])
    mem.write(TIMER+104,4,end[1])
    run(m,POLL,{0x5cf2d4b},seen)
    # Initialized worker TLS, enabled with one unit left.
    seen.update([0x5cf2d4b,0x5cf2d57,0x5cf2d85,0x5cf2da1,0x5cf2dde])
    r[X.RBX] = N.VALUE+0x1130
    run(m,0x5cf2d54,{0x5cf2d57},seen)
    r[X.RAX] = 1
    run(m,0x5cf2d5d,{0x5cf2d85},seen)
    r[X.RBP] = 0x101
    run(m,0x5cf2d8b,{0x5cf2da1},seen)
    require(r[X.RAX] == 0,'budget')
    run(m,0x5cf2da6,{0x5cf2dde},seen)
    require((r[X.R15],r[X.RAX]) == (N.CONFIG,1),'xadd')
    r[X.RAX] = mem.read(r[X.R15],8)
    mem.write(r[X.R15],8,r[X.RAX]+1)
    run(m,0x5cf2de3,{0x5cead40},seen)
    require((r[X.RDI],r[X.RSI],r[X.RDX]) == (TIMER+16,*end),'registration')
    require([mem.read(TIMER+k,8) for k in (16,24,56)] ==
            [tag,N.CONFIG,(1<<64)-1],'entry')
    pc = run(m,0x5cead40,{QUEUE,0x5ceae43,0x5ceae5c},seen)
    require(pc == stop,hex(pc))
    if pc != QUEUE:
        return hex(pc)
    delta = (end[0]-origin[0])*10**9 + end[1]-origin[1]
    expected = min(LIMIT,max(0,(delta+999999)//1000000))
    actual = tuple(r[k] for k in [X.RDI,X.RSI,X.RDX,X.RCX])
    require(actual == (ctx+80,ctx,expected,TIMER+32),actual)
    return actual[2]


def main():
    image = X.load_image()
    saved = prefix(image,SITES[1],set())
    seen = set()
    for i,args,error in inputs(image):
        m,end = suspend(i,args,error,saved,set())
        origin = (0,0)
        print(i,error,end,origin,ticks(m,end,origin,seen))
        if i == 1:
            for deadline,base,stop in [
                ((10,k),(10,0),QUEUE) for k in
                (0,1,999999,1000000,1000001,999000000,999000001,999999999)
            ] + [
                *[((t//1000,t%1000*1000000),(0,0),QUEUE)
                  for t in (LIMIT-1,LIMIT,LIMIT+1)],
                ((10,1),(10,2),QUEUE), ((10,0),(9,999999999),QUEUE),
                ((MAX,999000001),(0,0),0x5ceae5c), ((10,0),(0,10**9),0x5ceae43)
            ]:
                m,_ = suspend(i,args,error,saved,set())
                print('control',deadline,base,ticks(m,deadline,base,seen,stop))
    require(i == 35,'count')
    native(image,{image.fde(a)[0] for a in seen},seen)


if __name__ == '__main__':
    main()
