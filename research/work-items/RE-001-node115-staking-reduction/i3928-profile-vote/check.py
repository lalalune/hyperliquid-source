"""#115 static control-flow comparison, synthetic storage and call results."""
import sys
from pathlib import Path
from struct import pack, unpack_from
from hashlib import sha256
from itertools import product
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'i3928-profile-entry'))
from replay import Search, x, image, dump, probe, source, base
for f in ('vote.rs','submit.rs'):
    p=source.parent/'profiles'/f
    print(p,sha256(p.read_bytes()).hexdigest())
dump(0x368b9d0,0x368c5ab)
dump(0x3f0e920,0x3f0eb08)
tree=1<<63
history,entry,pair,payload=base+256,base+512,base+768,base+1024


class Vote(Search):
    def select(self,pc):
        if pc==0x368bb78:
            self.regs[x.RBP],self.regs[x.R13]=entry,pair
            return 0x368c0b9
        return pc

    def run(self,data):
        self.setup(bytes(4096))
        q,tag=data[1],unpack_from('<Q',data,2)[0]
        r,m=self.regs,self.memory
        m.write(entry+32,1,data[0])
        m.put_bytes(pair,data[10:74])
        m.put_bytes(payload,data[74:107])
        m.write(history+88,8,77)
        self.real={0x368b9d0}
        r[x.RSI],r[x.RDX],r[x.RCX],r[x.R8]=91,payload,history,1
        pc,trace=0x3f0e920,''
        for _ in range(9000):
            pc=self.select(pc)
            a,b,h=r[x.RDI],r[x.RSI],r[x.RDX]
            if pc in (0,0x368c544,0x368c553):
                if not pc:
                    if not (h==91 and r[x.RSP]==x.STACK_TOP):
                        raise AssertionError()
                return trace+f'={m.read(entry+32,1)}/{2 if pc else r[x.RAX]}'
            if pc in (0x368c0cb,0x368c114):
                if not ((a,b)==(pair,history) and m.read(entry+32,1)):
                    raise AssertionError()
                trace+=f'Q{m.read(b+88,8)}'
                r[x.RAX],q=q&1,q>>1
            elif pc in (0x368c0fe,0x368c187):
                if not (a==pair):
                    raise AssertionError()
                trace+='I'+m.bytes_at(b,32).hex()
            elif pc in (0x368c14f,0x368c232,0x368c199,0x368c245):
                if not (not m.read(entry+32,1)):
                    raise AssertionError("pending during clone")
                second=int(pc in (0x368c232,0x368c245))
                if pc in (0x368c199,0x368c245):
                    if not (b==pair+32*second):
                        raise AssertionError()
                    trace+=f'S{second}'
                    m.put_bytes(a,pack('<4Q',0 if second else tag,123,4,5))
                else:
                    trace+=f'T{second}{b}/{h}'
                    m.put_bytes(a,pack('<3Q',b+9,h,7))
            elif pc==0x3f0e9ff:
                trace+=f'B{a}/{b}'
                pc+=6
                continue
            elif pc in (0x3f0ea36,0x3f0eac6):
                root,height,count=unpack_from('<QQQ',m.bytes_at(b+16,16)+m.bytes_at(b+64,8)) if m.read(b,8) else (0,0,0)
                trace+=f'D{int(pc==0x3f0eac6)}{root}/{height}/{count}'
                m.write(a,8,0)
            else:
                pc=self.advance(pc)
                continue
            pc+=5
        raise AssertionError('instruction limit')


def fixture(p,q,a,b,flag=1):
    def record(n):
        return [(8,99,1,3),(tree,0,55,0),(tree,87,2,5),(tree,0,0,1)][min(n,3) if n<4 else 0]
    return pack('<BB9QB',p,q,[4,0,0,0,tree+1,0][a],*record(a),*record(b),flag)+bytes(range(32))


if __name__=='__main__':
    cases=[fixture(*args) for args in product(range(2),range(4),range(6),range(4),[0,1,2,255])]
    machine=Vote(image)
    expected=[machine.run(case) for case in cases]
    actual=probe(b''.join(cases),here)
    if not (len(actual)==len(expected)):
        raise AssertionError()
    for i,(a,e) in enumerate(zip(actual,expected)):
        if not (a==e):
            raise AssertionError((i,a,e))
        print(i,e)
    for addr,v,i in [(0x368ba12,2,1),(0x368c124,1,577),(0x368c107,0x84,577)]:
        try:
            changed=Vote(image,{addr:v}).run(cases[i])
        except AssertionError as exc:
            if not (str(exc) == "pending during clone" and addr == 0x368c124):
                raise AssertionError()
            changed=str(exc)
        if not (changed!=expected[i]):
            raise AssertionError()
        print('detected',hex(addr),v,i,changed)
    print('matched',len(actual),'accepted',sum(t.endswith('/1') for t in actual))
