"""Static evaluation of the two halves of a #115 stake history value."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-execution-startup'))
from initial import x, Init, STATE, INIT, NIL, MAX, words, InvalidChain
from state115 import PROJECT

CONTEXT = STATE+0xd88
PAYLOAD,WEIGHTS,CHOICES,OUTER,INNER = (x.HEAP_BASE+i for i in (0x8000,0x10000,0x16000,0x18000,0x20000))


class Stake(Init):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.machine.real.skip.remove(PROJECT)
        self.machine.slots.pop(PROJECT)

    def resize(self,m):
        old,size = m.regs[x.RDI],m.regs[x.RSI]
        n = next(e[1] for e in self.log if e[0]=="malloc" and e[2]==self.ids[old])
        assert 0<min(n,size)
        m.regs[x.RDI] = size
        self.h_malloc(m)
        self.put(m.regs[x.RAX],self.raw(old,min(n,size)))

    def values(self):
        a = INIT
        cap,p,head,n = [self.r(a+i,8) for i in (0,8,16,24)]
        if cap==NIL:
            def walk(node,h):
                length = self.r(node+0x13e,2)
                assert length<=11
                for i in range(length+1):
                    if h:
                        yield from walk(self.r(node+0x140+8*i,8),h-1)
                    if i<length:
                        yield [self.raw(node+0x60+20*i,20).hex(),self.r(node+8+8*i,8)]
            rows = list(walk(p,head))
            assert len(rows)==n>64
            return rows
        assert head==0 and n<=cap and n<=64
        result = []
        for i in range(n):
            row = p+i*32
            result.append([self.raw(row,20).hex(),self.r(row+24,8)])
        return result

    def weights(self,entries,head):
        n = len(entries)
        if head is not None:
            cap = n+1
            assert 0<=head<cap*2
            for i,(key,v) in enumerate(sorted(entries)):
                row = WEIGHTS+40*((head+i)%cap)
                self.put(row,bytes.fromhex(key))
                self.put(row+24,words(v,MAX-v))
            return words(cap,WEIGHTS,head,n)

        def node(ptr,items,parent=0,index=0):
            self.put(ptr+0xb0,words(parent))
            self.w(ptr+0x194,2,index)
            self.w(ptr+0x196,2,len(items))
            assert len(items)<=11
            for i,(k,v) in enumerate(items):
                self.put(ptr+0xb8+20*i,bytes.fromhex(k))
                self.put(ptr+16*i,words(v,MAX-v))

        entries = sorted(entries)
        if n<=11:
            node(WEIGHTS,entries)
        else:
            count = n//12+1
            base,remainder = divmod(n-count+1,count)
            pivot = []
            for i in range(count):
                child = WEIGHTS+512*(i+1)
                self.w(WEIGHTS+0x198+8*i,8,child)
                length = base+int(i<remainder)
                node(child,entries[:length],WEIGHTS,i)
                entries = entries[length:]
                if entries:
                    pivot.append(entries.pop(0))
            node(WEIGHTS,pivot)
        return words(NIL,WEIGHTS if n else 0,int(n>11),n)

    def convert(self,q):
        chain,limit,minimum,weights,signers,delegated,validators,head,signer_head = q
        self.start([0,0])
        self.put(x.HEAP_BASE+0x50000,self.materialized)
        self.table(signers,signer_head)
        self.w(CONTEXT+0x308,8,minimum)
        self.put(CONTEXT+0xf0,words(len(delegated)+1,OUTER,0,len(delegated)))
        for i,(key,inner,value) in enumerate(sorted(delegated)):
            self.put(OUTER+56*i,bytes.fromhex(key))
            self.put(OUTER+56*i+24,words(1,INNER+48*i,0,1))
            self.put(INNER+48*i,bytes.fromhex(inner))
            self.w(INNER+48*i+24,8,value)
        self.put(PAYLOAD,words(int(limit is not None),limit or 0)+self.weights(weights,head))
        assert len(validators)<=11
        self.put(PAYLOAD+48,words(CHOICES if validators else 0,0,len(validators)))
        self.put(CHOICES,words(0)+b''.join(bytes.fromhex(key) for key in sorted(validators)))
        self.w(CHOICES+0xe6,2,len(validators))
        try:
            self.machine.run(PROJECT,{x.RDI:INIT,x.RSI:chain,x.RDX:PAYLOAD,x.RCX:CONTEXT})
        except InvalidChain:
            assert chain==0
            return None
        return [self.values(),self.extract(INIT+32)]
