"""#115 begin-block sampling from the second owner layout."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'read-frontier'))
from probe import x, img, slots, OWNER, CH, STACK, fragment, base

LIST, AUX, TIME = CH+0x2000, CH+0x3000, CH+0x4000
SENTINEL = 1<<63


def run(words, period, last, rows, ledgers, mask, first, second=False, changes=None):
    cpu = x.Machine(img,changes)
    m,r = cpu.memory,cpu.regs
    m.reset(0x22000)
    r[x.RBX],r[x.R14],r[x.RSP] = OWNER,TIME,STACK
    def put(addr,*values):
        for i,v in enumerate(values):
            m.write(addr+8*i,8,v)
    def stamp(addr,values):
        for i,v in enumerate(values):
            m.write(addr+4*i,4,v)
    put(STACK+24,OWNER)
    put(OWNER+0x4168,period,last)
    put(OWNER+0x3ac8,base,rows)
    put(OWNER+0x7c8,CH,ledgers)
    stamp(OWNER+96,words)
    stamp(TIME,(0xfd0016,19,777))
    stamp(OWNER+0x4208,(first,99,55))
    stamp(OWNER+0x4214,(3,12,34))
    events=[]
    for i in range(3):
        put(CH+1296*i+0x378,SENTINEL if mask>>i&1 else SENTINEL+1)
        put(base+512*i+0x138,3,base+512*i+0x180,1)
        put(base+512*i+0x180,99)
    def collect(c):
        i=len(events)
        context=r[x.RSI]
        row=base+512*i
        ledger=CH+1296*i
        assert [m.read(context+j,8) for j in (24,32,40,48)]==[ledger+0x4c8,row,row+24,ledger+0x148]
        events.append(i)
        records=[] if i==2 else [(7,0,101+i),(9,1,11+i),(7,0,201+i),(9,5,21+i),(7,2,0),(7,0,401)]
        put(r[x.RDI],len(records),LIST,len(records))
        for k,v in enumerate(records):
            put(LIST+24*k,*v)
    def lookup(c):
        assert r[x.RSI]==base+512*events[-1]+0x138 and r[x.RDX]==7
        put(r[x.RDI],r[x.RSI])
    def free(c):
        assert (r[x.RDI],r[x.RSI])==(LIST,144)
    diagnostics=[]
    for slot in (0x64e4ea8,0x64df4a0):
        m.statics[slot]=slots[slot]
    cpu.slots.update({slots[0x64e4ea8]:lambda c:diagnostics.append(r[x.RDI]),slots[0x64df4a0]:free})
    cpu.calls.update({k:lambda c:None for k in (0x5c842e0,0x564cf40,0x5acc8c0,0x5631990)})
    cpu.calls.update({0x5b32600:collect,0x4dc3d30:lookup,
                      0x4da7a60:lambda c:r.__setitem__(x.RAX,m.read(r[x.RDI],8))})
    if second:
        for old,new in [(0x564cf40,0x2cd3b70),(0x5acc8c0,0x22b3160),(0x5631990,0x2c972e0),
                        (0x5b32600,0x231e120),(0x4dc3d30,0x2db61f0),(0x4da7a60,0x2424570)]:
            cpu.calls[new]=cpu.calls[old]
    start,gate,skip,ends = ((0x2be0629,0x2be07a4,0x2be106f,(0x2be0a96,0x2be0b67)) if second else
                           (0x54b73ff,0x54b757a,0x54b7e57,(0x54b7866,0x54b7937)))
    end=fragment(cpu,start,(gate,skip),150)
    entered=int(end==gate)
    if entered:
        assert [m.read(STACK+0x280+i*8,8) for i in range(4)]==[0,8,0,0]
        put(STACK+0x280,8,AUX,0,0)
        cpu.real=set([0x4dd9ad0,0x4dc14b0,0x57f47c0,0x57eddb0,0x580cf10])
        cpu.real.update([0x2dc3de0,0x2db7420,0x24c5280,0x24ba2b0,0x24d9b90])
        fragment(cpu,end,ends,5000)
    n=m.read(STACK+0x298,8) if entered else 0
    assert n<=1
    aux=AUX+16*m.read(STACK+0x290,8) if n else AUX
    if n:
        assert m.read(aux,8)==9
    assert diagnostics in ([],[5])
    out=[entered,m.read(OWNER+0x4170,8),len(diagnostics),len(events),n,m.read(aux+8,8) if n else 0]
    out.extend(m.read(OWNER+0x4208+4*i,4) for i in range(6))
    for i in range(rows):
        row=base+i*512
        length=m.read(row+0x148,8)
        out.extend([length,*(m.read(row+0x180+8*k,8) for k in range(length))])
    return out

if __name__=='__main__':
    for va in (0x54b66b0,0x2bdf8f0,0x4dd9ad0,0x2dc3de0):
        print('FDE',*map(hex,img.exact_fde(va)))
    for words,period,last in [((1970<<13|17,1,1),1000,0),((1970<<13|17,1,1),1000,1),
                              ((2024<<13|33,11,987654321),1<<32,0),((0xffffffef,0,1),1,0)]:
        for rows,ledgers in [(0,0),(0,2),(2,0),(1,3),(3,1),(2,2),(3,3)]:
            for mask in range(4):
                for first in (0,7):
                    args=words,period,last,rows,ledgers,mask,first
                    a,b=run(*args),run(*args,True)
                    assert a==b
                    print(*words,*args[1:],*a)
    for va,old,new,mask in [(0x54b74fb+1,0x86,0x82,3),(0x54b775b,0x75,0x74,1),
                            (0x54b7833,0x75,0x74,3),(0x54b7925,8,12,0)]:
        assert img.blob[img.offset(va)]==old
        args=(1970<<13|17,1,1),1000,int(va==0x54b74fc),3,3,mask,7
        good,bad=run(*args),run(*args,changes={va:new})
        assert good!=bad
        print('detected',hex(va),good,bad)
