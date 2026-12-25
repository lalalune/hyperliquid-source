"""Trace the completed poll through candidate selection on synthetic rings."""
from itertools import product
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'rpc-peer-poll'))
import poll
from poll import X, BASE, native, require, run

QUEUE = BASE+0x250
SLOTS = X.HEAP_BASE+0x350000
REF = SLOTS+256
DRAW = 0x5a8a350
START = 0x5a85306


def completed(image):
    saved = poll.prefix(image,poll.SITES[1],set())
    row = next(iter(poll.inputs(image)))
    m = poll.setup(row,saved,1,set())
    with patch.object(poll,'setup',return_value=m):
        result = poll.observe(row,saved,1,1,0,8,set())
    require(result.endswith(' 5a85306'),'elapsed path')
    require((m.regs[X.RBX],m.regs[X.R12])==(BASE,QUEUE),'ring pointer')
    m.real |= {0x5646050}
    return m


def choose(m,head,n,words,draws,seen,start=START):
    mem,r = m.memory,m.regs
    for i,value in enumerate((len(words),SLOTS,head,n)):
        mem.write(QUEUE+8*i,8,value)
    for i,value in enumerate(words):
        mem.write(SLOTS+4*i,4,value)
    mem.write(REF,8,9)
    mem.write(BASE+0x2a0,4,123)
    def sample(vm):
        args = r[X.RSI]
        require(mem.read(r[X.RDI],8)==REF and mem.read(REF,8)==10,'borrow')
        require((mem.read(args,8),mem.read(args+8,8),mem.read(args+16,1))
                == (0,n-1-len(used),0),'draw descriptor')
        r[X.RAX] = draws[len(used)]
        used.append(r[X.RAX])
    used = []
    if draws is not None:
        m.calls[DRAW] = sample
    before = r[:]
    run(m,start,{0x564605e},seen)
    require(r[X.RDI]==QUEUE,'shuffle input')
    # Initialized FS path, inject the per-thread handle after its load.
    seen.update((0x564605e,0x5646067,0x564606d,0x5646076,0x564607d))
    r[X.RAX] = REF
    pc = run(m,0x5646080,{0x56460c1,0x5646161},seen)
    if pc == 0x56460c1:
        seen.add(pc)  # 15-byte alignment nop
        pc = 0x56460d0
    while pc == 0x56460d0:
        seen.add(pc)
        pc = m.step(X.decode(m.read_code,pc))
        pc = run(m,pc,{0x56460d0,0x5646172,0x5646161},seen)
    selected = '-'
    if pc == 0x5646172:
        seen.add(pc)
        state = 'bounds'
    else:
        pc = run(m,pc,{0x5a8531c,0x5a854f0},seen)
        require(mem.read(REF,8)==9 and r[X.RSP]==before[X.RSP],'return')
        if pc == 0x5a854f0:
            state = 'pop'
            selected = mem.read(BASE+0x2a0,4)
        else:
            state = 'empty'
            require(mem.read(BASE+0x2a0,4)==123,'no pop')
    result = [state,mem.read(QUEUE+16,8),mem.read(QUEUE+24,8),selected]
    result.extend(mem.read(SLOTS+4*i,4) for i in range(len(words)))
    r[:] = before
    return ' '.join(map(str,result))


def compare(model,rows):
    data = ''.join(' '.join(map(str,args))+'\n' for args,_ in rows)
    actual = subprocess.check_output([model],input=data,text=True).splitlines()
    require(actual==[out for _,out in rows],'Rust differential')


def main():
    image = X.load_image()
    m = completed(image)
    seen,rows = {0x5a86a77},[]
    for cap in range(1,6):
        words = [0,0xffffffff,0x1020304,0x80000000,17][:cap]
        for head,n in product(range(cap),range(cap+1)):
            draws = list(product(*(range(i) for i in range(n,1,-1))))
            if n>=2:
                draws += [(n,), (2**64-1,)]
            if n>=3:
                draws += [(0,n), (0,n-1)+ (0,)*(n-3)]
            for picks in draws:
                output = choose(m,head,n,words,picks,seen)
                rows.append(([cap,head,n,*words,*picks],output))
                print(cap,head,n,','.join(map(str,picks)) or '-',output)
    compare(sys.argv[1],rows)
    native(image,{image.fde(a)[0] for a in seen}|{DRAW},seen)


if __name__=='__main__':
    main()
