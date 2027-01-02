"""Replay the four acquisition calls. Synthetic allocation, no native node code."""
from pathlib import Path
from struct import pack
from hashlib import sha256
import sys
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'i3928-profile-entry'))
from replay import Search, x, image, dump, probe, source, base
for path in [source.parent/'profiles/vote/store.rs',source.parent/'profiles/vote/store/acquire.rs',here/'probe.rs']:
    print(path.name,sha256(path.read_bytes()).hexdigest())
functions=[(0x3ccef30,0x3ccf376),(0x3f14910,0x3f14a4b),
           (0x3ccf380,0x3ccf5c2),(0x3f17f20,0x3f1807a),(0x45596d0,0x4559807)]
if not (image.exact_fde(0x368b9d0)==(0x368b9d0,0x368c5ab)):
    raise AssertionError()
dump(0x368c02f,0x368c0b9,False)
for f in functions:
    dump(*f)
tree=1<<63
ring,root,pairs=base+128,base+4096,base+12000

class Acquire(Search):
    def run(self,case):
        large,n,head,key,mode=case
        self.setup(bytes(18000))
        m,r=self.memory,self.regs
        def put(at,*values):
            m.put_bytes(at,pack('<'+'Q'*len(values),*values))
        def get(at):
            return m.read(at,8)
        def row(i):
            addr=pairs+i*64
            put(addr,*([8,5000+i,0,1]*2))
            return pack('<5Q',1,addr,0,1,mode&1) if mode&2 else pack('<5Q',0,8,0,0,mode&1)
        rows=[pack('<Q',2*i)+row(i) for i in range(n)]
        ranks={}
        def make_tree(at):
            # Height one, 5..11 keys per child.
            children=(n+12)//12
            if not (children>=2):
                raise AssertionError()
            put(at,root,1,n)
            def node(addr,ids):
                m.write(addr+0x21a,2,len(ids))
                for j,i in enumerate(ids):
                    put(addr+8+j*8,2*i)
                    m.put_bytes(addr+96+j*40,rows[i][8:])
                ranks[addr+96]=ids
            keys=[]
            for j in range(children):
                leaf=root+700*(j+1)
                put(root+0x220+8*j,leaf)
                lo=j*(n+1)//children
                hi=(j+1)*(n+1)//children-1
                node(leaf,list(range(lo,hi)))
                if hi<n: keys.append(hi)
            node(root,keys)
        def make_ring(at):
            put(at,68,ring,head,n)
            for i,data in enumerate(rows):
                m.put_bytes(ring+48*((head+i)%68),data)
        if large:
            put(base,tree)
            make_tree(base+8)
        else:
            make_ring(base)
        self.real={a for a,b in functions}
        r[x.RSP]=sp=x.STACK_TOP-1024
        r[x.R14]=tree
        put(sp+24,base)
        put(sp+56,key)
        pc=0x368c02f
        for _ in range(5000):
            a,b,c=r[x.RDI],r[x.RSI],r[x.RDX]
            if pc==0x3ccefe5:
                if not (get(b+64)==n):
                    raise AssertionError()
                make_ring(a)
                put(a+16,n)
            elif pc==0x3ccf04b:
                if not (not get(a)):
                    raise AssertionError()
            elif pc==0x3ccf0cf:
                if not (m.bytes_at(b,32)==pack('<4Q',68,ring,head,n)):
                    raise AssertionError()
                make_tree(a)
            elif pc in (0x3ccf1c6,0x3ccf1d1):
                if not (b==0):
                    raise AssertionError()
            elif pc==0x3f149eb:
                if not (a==base and b<=n):
                    raise AssertionError()
                rows.insert(b,m.bytes_at(c,48))
                head=0
                n+=1
                make_ring(base)
            elif pc==0x3f14984:
                if not (get(b)==base+8 and get(b+8)==key):
                    raise AssertionError()
                ids=ranks[get(b+16)+96]
                rank=ids[0]+get(b+32)
                if not (get(b+24)==0 and get(b+32)<=len(ids)):
                    raise AssertionError()
                put(a,base+17200,0,0)
                m.put_bytes(base+17296,m.bytes_at(c,40))
                put(base+24,n+1)
                ranks[base+17296]=[rank]
            elif pc==0x3f18022:
                if not (a==r[x.RBP] and b==0 and get(a+24)==0):
                    raise AssertionError()
                put(a,1,base+17000,0,1)
                m.put_bytes(base+17000,m.bytes_at(c,64))
            elif pc==0x368c0b9:
                if not (r[x.RSP]==sp):
                    raise AssertionError()
                value=r[x.RBP]
                if get(base)==tree:
                    rank,=[ids[(value-addr)//40] for addr,ids in ranks.items()
                           if addr<=value<addr+40*len(ids) and (value-addr)%40==0]
                else:
                    if not (get(value-8)==key):
                        raise AssertionError()
                    rank=((value-ring-8)//48-get(base+16))%68
                return ' '.join(map(str,[m.read(value+32,1),*[get(r[x.R13]+8*i) for i in range(8)],
                                         int(get(base)==tree),get(base+24),rank]))
            else:
                pc=self.advance(pc)
                continue
            pc+=5
        raise AssertionError('step bound')

if __name__=='__main__':
    cases=[bytes([kind,n,h,k,mode]) for kind in (0,1)
           for n in ([31,32,33,63,64,65] if kind else [0,1,31,32,63,64,65])
           for h in ([0] if kind else [0,37,67])
           for k in sorted({0,1,n,2*n,255,max(0,2*n-2)}) for mode in range(4)]
    machine=Acquire(image)
    actual=probe(b''.join(cases),here)
    for i,(case,line) in enumerate(zip(cases,actual,strict=True)):
        expected=machine.run(case)
        if not (line==expected):
            raise AssertionError((i,case,line,expected))
        print(case.hex(),expected)
    for addr,new,case in [(0x3ccef62,31,[1,31,0,0,0]),(0x3ccf093,64,[0,64,0,1,0]),
                          (0x3f14941,0,[0,0,0,0,0]),(0x3f17f5a,2,[0,0,0,0,0])]:
        changed=Acquire(image,{addr:new}).run(case)
        if not (changed!=machine.run(case)):
            raise AssertionError()
        print('detected',hex(addr),new,case,changed)
    print('matched',len(cases))
