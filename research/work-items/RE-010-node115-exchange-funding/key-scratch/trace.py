"""Follow split iterators into sort, through release or allocation error."""
from pathlib import Path
from hashlib import sha256
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'key-vector'))
from vector import x, img, slots, prepare, base, buf, malloc, error, fragment, STACK

scratch = base+0x14000
release = slots[0x64df4a0]
wrapper, drift = 0x4f3a3e0,0x4f619f0
assert slots[0x64e4e30]==wrapper and release==0x635de30


def run(entry,keys,mode,fail=False,changes=None):
    c,keep = prepare(keys,len(keys)//2,mode,changes)
    m,r = c.memory,c.regs
    events = []
    second = entry==0x22c06b0
    build = 0x243c5e0 if second else 0x51d1410
    dst = STACK+(0x130 if second else 0x120)
    site = 0x2be0c2b if second else 0x54b79fb
    r[x.RSP] = STACK
    m.copy(STACK+0x60,base,80)
    c.calls[0x231e050] = c.calls[0x5963a10]
    def allocate(cpu):
        size = r[x.RDI]
        events.append(('alloc',size))
        r[x.RAX] = buf if size==32 else (0 if fail else scratch)
    def free(cpu):
        events.append(('free',r[x.RDI],r[x.RSI],r[x.RDX]))
    c.slots.update({malloc:allocate,release:free})
    for slot in (0x64e4e30,0x64df4a0):
        m.statics[slot] = slots[slot]
    c.real.update((0x5b89b80,entry,0x294c650,wrapper,drift,build))
    fragment(c,site-13,(entry,),5)
    assert (r[x.RDI],r[x.RSI])==(dst,STACK+0x60)
    stop = fragment(c,entry,(wrapper,),100000)
    assert r[x.RDI]==buf and r[x.RSI]==len(keep)
    context = r[x.RDX]
    stop = fragment(c,stop,(drift,error),100)
    if stop==error:
        events.append(('error',r[x.RDI],r[x.RSI]))
        return events,[]
    assert (r[x.RDI],r[x.RSI],r[x.R9])==(buf,len(keep),context)
    addr = 'stack' if r[x.RDX]==r[x.RSP]+8 else r[x.RDX]
    events.append(('sort',addr,r[x.RCX],r[x.R8]))
    fragment(c,stop,(build,),100000)
    start,ptr,cap,end = [m.read(r[x.RSI]+i,8) for i in range(0,32,8)]
    assert start==ptr==buf and end==buf+8*len(keep)
    assert cap==1<<(len(keep)-1).bit_length()
    assert keep==[m.read(buf+8*i,8) for i in range(len(keep))]
    events.append(('build',cap,len(keep)))
    nodes = {}
    live = {buf:8*cap}
    def node(cpu):
        size = r[x.RDI]
        assert size in (104,200)
        addr = base+0x16000+256*len(nodes)
        nodes[addr] = live[addr] = size
        r[x.RAX] = addr
    def drop(cpu):
        assert live.pop(r[x.RDI])==r[x.RSI] and r[x.RDX]==0
    def move(cpu):
        assert r[x.RDX]<=96
        m.copy(r[x.RDI],r[x.RSI],r[x.RDX])
        r[x.RAX] = r[x.RDI]
    c.slots.update({malloc:node,release:drop})
    for slot in (0x64df568,0x64df508):
        m.statics[slot] = slot
        c.slots[slot] = move
    c.real.update((0x4ca9df0,0x1cf0b40,0x5242f10,0x24722c0))
    fragment(c,build,(site+5,),100000)
    assert r[x.RSP]==STACK and live==nodes
    top,height,count = [m.read(dst+i,8) for i in (0,8,16)]
    assert count==len(keep) and height in (1,2)
    seen,ordered = set(),[]
    def walk(addr,h,parent,edge):
        assert addr not in seen and nodes[addr]==(200 if h else 104)
        seen.add(addr)
        assert m.read(addr,8)==parent
        if parent:
            assert m.read(addr+96,2)==edge
        n = m.read(addr+98,2)
        assert (5 if parent else 1)<=n<=11
        for i in range(n+1):
            if h:
                walk(m.read(addr+104+i*8,8),h-1,addr,i)
            if i<n:
                ordered.append(m.read(addr+8+i*8,8))
    walk(top,height,0,0)
    assert ordered==keep and seen==set(nodes)
    if 141<=count<=147:
        assert (height,len(nodes)) == ((1,13) if count<=143 else (2,16))
    fragment(c,site+5,(site+18,),100000)
    assert not live
    print('released',hex(entry),len(keep),height,len(nodes))
    return events,[m.read(p,8) for p in ordered]


print("RE-010 #3919 node #115",sha256(img.blob).hexdigest())
for site in (0x54b79fb,0x2be0c2b):
    offset = img.offset(site-13)
    print("caller",*map(hex,img.fde(site)),hex(site-13),img.blob[offset:offset+31].hex())
for va in (0x5346dd0,0x22c06b0,wrapper,drift):
    a,b = img.exact_fde(va)
    body = img.blob[img.offset(a):img.offset(a)+b-a]
    print('FDE',hex(a),hex(b),sha256(body).hexdigest())
    if va==wrapper:
        assert sha256(body).hexdigest()=='734315e81a30c3822e7d9b04feed73e8c960db90707a83466b1ba13615810f9f'
        print('wrapper',body.hex())
for entry in (0x5346dd0,0x22c06b0):
    for n in (63,64,65,66,143,144,145,146,147,511,512,513,514,515):
        keys = list(range(n-2))+[2**63,2**64-1]
        for mode in (0,2):
            count = n-2*(mode==2 and n>135)
            heap = count>512
            expected = [('alloc',32)]
            if heap:
                expected.append(('alloc',8*count))
                failure,empty = run(entry,keys,mode,True)
                assert not empty and failure==expected+[('error',8,8*count)]
                print('null',hex(entry),n,mode,failure)
            expected.append(('sort',scratch if heap else 'stack',max(count,512),int(count<65)))
            if heap:
                expected.append(('free',scratch,8*count,0))
            expected.append(('build',1<<(count-1).bit_length(),count))
            events,values = run(entry,keys,mode)
            assert events==expected,events
            print('path',hex(entry),n,mode,events)
            print(mode,n//2,0,2024<<13|17,n,*keys,'|',1,count,*values)

# Ordered inputs can hide wrong mode, capacity and release decisions.
for field,old,new,n,fail in [(0x4f3a47d,65,64,64,False),
                             (0x4f3a419,1,2,513,False),
                             (0x4f3a490,0,1,513,False),
                             (0x4f3a4ba,8,4,513,True)]:
    assert img.blob[img.offset(field)]==old
    args = 0x5346dd0,list(range(n)),0,fail
    good,values = run(*args)
    bad,other = run(*args,changes={field:new})
    assert good!=bad and values==other
    print('detected',hex(field),good,bad)
