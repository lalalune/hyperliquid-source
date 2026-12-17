"""Evaluate the #115 checkpoint path using synthetic initialized state."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-replay-state'))
from state115 import Publisher, STATE, OUT, REF, INIT, CONFIG, NIL, MAX, words, x

START,HISTORY = 0x2cbfd10,0x2af6580
KEYS = {0x64fdb30:0x46e83c0,0x64fdb50:0x46e7ff0,0x64fdb70:0x46e87c0,0x64fdb90:0x46e7ec0}
STAKE,JAILED = 0x5ad0110,0x5acfd40


class Init(Publisher):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.lazy = {}
        self.memory.bytes_at = self.read
        self.memory.statics[0x64f01d8] = 0
        m = self.machine
        for pc,hook in [(0x2ca03a0,self.drop_initial)]:
            m.real.skip.add(pc)
            m.calls[pc] = hook
        m.real.skip.add(self.memory.statics[0x64df6b8])
        m.slots[self.memory.statics[0x64df6b8]] = self.invalid

    def read(self,address,n):
        if 0x64fdb30<=address<0x64fdbb0:
            slot = address-(address-0x64fdb30)%32
            off = address-slot
            assert off+n<=32
            return self.lazy[slot][off:off+n]
        return self.raw(address,n)

    def extract(self,addr):
        root,n = self.r(addr,8),self.r(addr+16,8)
        if not n:
            return []
        assert n<=11 and self.r(addr+8,8)==0 and self.r(root+0xe6,2)==n
        return [self.raw(root+8+i*20,20).hex() for i in range(n)]

    def init_keys(self):
        self.start([0,0])
        self.top = x.HEAP_BASE+0x50000
        sets = {}
        for slot,pc in KEYS.items():
            assert self.memory.statics[slot]==pc
            self.machine.run(pc,{x.RDI:OUT})
            self.lazy[slot] = self.raw(OUT,24)+words(0)
            sets[slot] = self.extract(OUT)
        self.materialized = self.raw(x.HEAP_BASE+0x50000,self.top-x.HEAP_BASE-0x50000)
        return sets

    def invalid(self,m):
        assert self.r(STATE+0xb9a,1)==0 and m.regs[x.RDI]==0x7de6a6
        assert self.raw(m.regs[x.RDI],13)==b'invalid chain'
        raise InvalidChain

    def drop_initial(self,m):
        msg = m.regs[x.RDI]
        assert self.r(msg+144,8)==self.r(STATE+48,8)
        self.drops += 1

    def project(self,m):
        assert m.regs[x.RSI]==self.flag and m.regs[x.RCX]==STATE+0xd88
        token = self.r(m.regs[x.RDX],8)
        assert 0<token<65536
        p = x.HEAP_BASE+0x28000+0x120*self.projected
        self.projected += 1
        assert p+0x120<CONFIG
        self.put(p,token.to_bytes(20,'little')+bytes(4)+words(1))
        leaf = p+32
        self.put(leaf,words(0)+(token+65536).to_bytes(20,'little'))
        self.w(leaf+0xe6,2,1)
        self.put(m.regs[x.RDI],words(1,p,0,1,leaf,0,1))

    def step(self,row):
        if row.va==HISTORY:
            m = self.machine
            assert m.regs[x.RSI]==REF
            assert self.r(m.regs[x.RDX],8)==self.r(m.regs[x.RCX],8)==0
        return super().step(row)

    def table(self,entries,head):
        addr = STATE+0xd88+0xd0
        base = CONFIG
        if head is None:
            assert len(entries)<=11
            self.put(addr,words(NIL,base if entries else 0,0,len(entries)))
            self.put(base,words(0))
            self.w(base+0x4ae,2,len(entries))
            for i,(key,value) in enumerate(sorted(entries)):
                self.put(base+0x3d0+20*i,bytes.fromhex(key))
                self.put(base+8+88*i+60,bytes.fromhex(value))
        else:
            cap = len(entries)+1
            assert 0<=head<cap
            self.put(addr,words(cap,base,head,len(entries)))
            for i,(key,value) in enumerate(sorted(entries)):
                row = base+(head+i)%cap*112
                self.put(row,bytes.fromhex(key))
                self.put(row+24+60,bytes.fromhex(value))

    def result_rows(self,addr,jail):
        cap,a,head,n = [self.r(addr+i,8) for i in (0,8,16,24)]
        assert n<=30 and n<=cap<NIL, (jail,hex(cap),hex(a),head,n)
        rows = []
        for i in range(n):
            row = a+((head+i)%cap)*(32 if jail else 64)
            if jail:
                v = self.extract(row+8)
            else:
                assert self.r(row+32,8)==1
                v = self.r(self.r(row+16,8),20)
                assert self.r(self.r(row+16,8)+24,8)==1
                assert self.extract(row+40)==[(v+65536).to_bytes(20,'little').hex()]
            rows.append([self.r(row,8),v])
        return rows

    def evaluate(self,args):
        self.start([0,0])
        self.put(x.HEAP_BASE+0x50000,self.materialized)
        chain,pair,e,signers,head,j,s,jl,sl = args
        self.drops = self.projected = 0
        self.flag = chain
        self.put(STATE+24,words(*pair,MAX,e))
        self.w(STATE+0xb9a,1,chain)
        self.table(signers,head)
        self.history(True,j,jl)
        self.history(False,s,sl)
        self.put(STATE+0xed8,self.raw(STATE+0x1a48,32))
        self.put(STATE+0xdd0,self.raw(STATE+0x1940,32))
        try:
            self.machine.run(START,{x.RDI:INIT,x.RSI:REF})
        except InvalidChain:
            return None
        assert self.drops==1
        return [self.result_rows(INIT+40,True),self.result_rows(INIT,False),
                self.r(INIT+32,8),self.r(INIT+72,8),[self.r(INIT+80,8),self.r(INIT+88,8)],
                self.r(INIT+96,8),self.r(INIT+104,8),self.extract(INIT+112),self.r(INIT+136,8)]


class InvalidChain(Exception):
    pass
