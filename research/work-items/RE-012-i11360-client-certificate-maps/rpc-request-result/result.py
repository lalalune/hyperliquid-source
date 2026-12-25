"""RE-012. Follow B2 poll output into the caller's tagged failure record."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'rpc-request-display'))
from outer import X, N, setup, require, native, FUNCS
from slice import START, END, LIMIT, poll

EXTRA = {0x5ab5b50,0x5aa9050,0x141e3a0,0x141e8f0,0x141c980,0x141e0e0,
         0x1609a70,0x16087a0,0x167d950,0x1609a40,0x1609930}
SLOTS = {0x63f3d68:0x141e8f0,0x64df6e8:0x141e3a0,0x64dfad0:0x167d950,
         0x6403200:0x1609a40,0x6403220:0x1609930,0x64e1940:0x1609a70,
         0x64df588:N.SHRINK}


def trace(image,cap,data,expected,aux,corrupt=False):
    n = setup(image)
    m = n.m
    mem,r = m.memory,m.regs
    rel = image.relative()
    for slot,target in SLOTS.items():
        require(rel[slot]==target,hex(slot))
        mem.statics[slot] = target
    for slot in range(0x6403308,0x6403370,8):
        mem.statics[slot] = rel[slot]
    m.real |= EXTRA
    sp,owner = X.STACK_TOP-0x1000,N.BUMP-0x2000
    out = sp+0x2a0
    r[:] = [X.POISON]*16
    r[X.RSP],r[X.RBX],r[X.R12] = sp,owner,N.VALUE
    for a,v in [(out,cap),(out+8,N.SRC),(out+16,len(data)),(owner+0xa60,LIMIT),
                (owner+0xa38,N.CONFIG),(owner+0xa40,0),(owner+0xa20,aux),
                (owner+0xa28,N.REF if aux else 1)]:
        mem.write(a,8,v)
    for off in (0xab0,0xcb0,0xa18):
        mem.write(owner+off,1,0)
    mem.write(N.VALUE,1,0)
    mem.put_bytes(N.SRC,data)
    n.live[N.SRC] = cap
    if aux:
        n.live[N.REF] = aux
    marker = bytes(range(24))
    mem.put_bytes(sp+0x1b0,marker)
    growth,cleanup = [],[]

    def grow(machine):
        ptr,size = r[X.RDI],r[X.RSI]
        old = n.live.pop(ptr)
        require(size>old,'growth')
        new = n.take(size)
        mem.put_bytes(new,mem.bytes_at(ptr,old))
        growth.append((old,size))
        r[X.RAX] = new

    def boundary(machine):
        cleanup.append((r[X.RDI]-owner,mem.read(owner+0xa18,1)))

    m.slots[N.SHRINK] = grow
    m.calls.update({0x5a50650:boundary,0x5a44990:boundary})
    visited = set()
    pc = START
    for _ in range(100000):
        if pc==END:
            require(mem.read(out,8)==5,'tag')
            error = n.error(out+8)
        if pc==0x5a6b9b5 and corrupt:
            mem.write(out+8,8,N.SRC)
        if pc==0x5a6bb7b:
            break
        if END in visited or pc==END:
            visited.add(pc)
        pc = m.step(X.decode(m.read_code,pc))
    require(pc==0x5a6bb7b and r[X.RSP]==sp,'stop')
    require(cleanup==[(0x980,0),(0x8e0,1)],cleanup)
    require(mem.bytes_at(sp+0x1f8,24)==marker,'metadata')
    require(mem.read(sp+0x1d8,1)==47 and mem.read(N.VALUE,1)==1,'flags')
    capacity,ptr,length = [mem.read(sp+off,8) for off in (0x1e0,0x1e8,0x1f0)]
    require(n.live.get(ptr)==capacity,'result owner')
    require(mem.bytes_at(ptr,length)==expected,'diagnostic')
    require(FUNCS|EXTRA <= visited,(FUNCS|EXTRA)-visited)
    require(growth==[(44,88),(26,88)] and capacity==length==88,'growth')
    require(n.frees==[40,16,cap,88,80]+([aux] if aux else []),n.frees)
    require(sum(n.live.values())==872+88 and n.dropped==1,'ledger')
    return visited,error,capacity,length,growth,n.frees


def main():
    image = X.load_image()
    rows = (HERE.parent/'rpc-integer-display/vectors.tsv').read_bytes().splitlines()[1:]
    messages = {}
    for line in rows:
        a,b,text = line.split(b'\t')
        messages['integer:'+a.decode()+':'+b.decode()] = b'request err: '+text
    seen = set()
    count = 0
    for name in ('rpc-frame-slice','rpc-lz4-length'):
        rows = (HERE.parent/name/'vectors.tsv').read_text().splitlines()[1:]
        for i,line in enumerate(rows,1):
            pair,want,_,_,err,_ = line.split()
            if not err.startswith('integer'):
                continue
            cap,data,_ = poll(image,bytes.fromhex(pair)[:-8])
            require(cap==int(want),'poll')
            aux = 31 if count%2 else 0
            args = image,cap,data,messages[err],aux
            path,error,c,l,g,f = trace(*args)
            require(error==err,error)
            seen.update(path)
            print(name,i,error,aux,c,l,g,f,messages[err].decode())
            try:
                trace(*args,corrupt=True)
            except ValueError as exc:
                require(str(exc)=='result owner',str(exc))
            else:
                raise AssertionError('accepted stale pointer')
            count += 1
    require(count==36,count)
    print('stale frame pointer rejected',count)
    for a,b in SLOTS.items():
        print(hex(a),hex(b),file=sys.stderr)
    native(image,FUNCS|EXTRA|{0x5a6a640},seen)


if __name__=='__main__':
    main()
