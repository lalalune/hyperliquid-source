"""Static #115 vote iterator and quorum handoff."""
from pathlib import Path
import sys
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'i3928-profile-entry'))
from replay import x,image,base,Search,pack,probe,dump,source,sha256
for f in [source.parent/'profiles/vote/store.rs',source.parent/'profiles/vote/store/quorum.rs',here/'probe.rs']:
    print(f.name,sha256(f.read_bytes()).hexdigest())
for a,b in [(0x36872c0,0x36874d1),(0x37c9b00,0x37c9c14)]:
    dump(a,b)
dump(0x368c0b9,0x368c121,False)

class Gate(Search):
    def run(self,case):
        self.setup(case+bytes(1024))
        m,r=self.memory,self.regs
        history=base+128
        m.put_bytes(history+88,case[64:72])
        r[x.RSI]=history
        self.real={0x37c9b00}
        pc=0x36872c0
        for _ in range(400):
            a,b,c=[r[i] for i in (x.RDI,x.RSI,x.RDX)]
            if pc==0x3687391:
                out=a
                tag,p,q,s,t,*_,n=[m.read(b+i,8) for i in range(0,72,8)]
                if tag==2:
                    if not ((q-p)%32==(t-s)%32==0):
                        raise AssertionError()
                    trace=f'R{p}/{(q-p)//32}/{s}/{(t-s)//32}'
                else:
                    if not (tag in (0,1)):
                        raise AssertionError()
                    trace=f'T{q}/{s}/{n}'
            elif pc==0x36873a0:
                if not ((a,c)==(history,out)):
                    raise AssertionError()
                trace+=f' Q{b}'
                r[x.RAX]=case[72]
            elif pc==0x36873ac:
                if not (a==out):
                    raise AssertionError()
                trace+=' D'
                r[x.RAX]=123
            elif pc==0x36874a2:
                if not (m.read(a,8)==m.read(a+16,8)==0):
                    raise AssertionError()
                trace+=' C'
            elif pc==0x36874b4:
                return trace+' trap'
            elif not pc:
                if not (r[x.RSP]==x.STACK_TOP):
                    raise AssertionError()
                return trace+' '+str(r[x.RAX]&255)
            else:
                pc=self.advance(pc)
                continue
            pc+=5
        raise AssertionError('step limit')

tree=1<<63
first=[(5,base+384,h,n) for h in range(10) for n in range(6)]
first.extend([(tree,0,87,0),(tree,base+384,2,37),(0,1,78,0)])
second=[(0,1,0,0),((1<<64)-1,1,0,1),(tree,0,47,0),(tree,base+768,0,0)]
cases=[pack('<9QB',*a,*b,2**50+i,q) for i,a in enumerate(first) for b in second for q in (0,1)]
machine=Gate(image)
actual=probe(b''.join(cases),here)
for i,(data,result) in enumerate(zip(cases,actual,strict=True)):
    expected=machine.run(data)
    if not (expected==result):
        raise AssertionError((i,result,expected))
    print(i,result)
print('matched',len(actual))
for addr,new,i in [(0x3687399,0x50,0),(0x368733b,4,104),(0x3687489,0x74,3)]:
    changed=Gate(image,{addr:new}).run(cases[i])
    if not (changed!=actual[i]):
        raise AssertionError()
    print('detected',hex(addr),new,i,changed)
