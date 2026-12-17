"""Static #115 computed-IP builder and filter on synthetic in-memory views."""
from pathlib import Path
from ipaddress import IPv4Address as IP
from hashlib import sha256
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-validator-publication'))
from publication import Publication, x, key, STATE, INIT, EXCLUDED, CLONED, words, NIL
from state115 import CONFIG

C = STATE+0x18f8
FW,DECISIONS,HISTORY,CURRENT,LOCAL,PAIRS,RESULT = (
    x.HEAP_BASE+i for i in (0x110000,0x118000,0x120000,0x140000,0x150000,0x160000,0x170000))
BUILD,FILTER,QUERY = 0x5b2aa70,0x5b2b150,0x4d56a00


class Ips(Publication):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        m = self.machine
        for pc in [0x4fbf4c6,0x4fbf794]:
            assert m.read_code(pc,5)==bytes.fromhex('f0480fc107')
            m.cache[pc] = x.Insn(pc,5,'release_reader')
        self.memory.statics[0x64fdfa8] = 0

    def side(self):
        sp = self.machine.regs[x.RSP]
        p,n = self.r(sp+24,8),self.r(sp+32,8)
        return [[self.raw(p+24*i,20).hex(),str(IP(self.raw(p+24*i+20,4)))] for i in range(n)]

    def step(self,row):
        self.last = row.va
        m = self.machine
        if row.op=='release_reader':
            addr = m.regs[x.RDI]
            old = self.r(addr,8)
            assert old==16 and m.regs[x.RAX]==(1<<64)-16
            self.w(addr,8,m.add_sub(old,m.regs[x.RAX],0,8,False))
            m.regs[x.RAX] = old
            return row.next
        if row.va==0x5b2b26e:
            self.report = self.side()
            return 0x5b2b371
        if row.va==0x5b2b23d:
            self.missing = self.side()
        if row.va==QUERY:
            self.queried.append(str(IP(m.regs[x.RSI].to_bytes(4,'little'))))
        if row.va in (0x4fbf44c,0x4fbf644):
            self.answers.append(m.regs[x.RAX]&255)
        return super().step(row)

    def table_hash(self):
        self.start([0,0])
        assert self.memory.statics[0x64fdf90]==0x5b09ce0
        self.machine.run(0x5b09ce0,{x.RDI:INIT})
        assert self.r(INIT,8)==self.r(INIT+16,8)==8
        p = self.r(INIT+8,8)
        return sha256(self.raw(p,64)).hexdigest()

    def install(self,pairs,rules,head):
        self.memory.statics[0x64fdf98] = PAIRS
        self.memory.statics[0x64fdfa0] = len(pairs)
        self.put(PAIRS,b''.join(IP(a).packed+IP(b).packed for a,b in pairs))
        self.put(FW,bytes(0x800))
        self.w(FW+0x128,4,1000000000)
        n = len(rules)
        if head is None:
            assert n<=11
            self.put(FW+0x6c8,words(NIL,DECISIONS if n else 0,0,n))
            self.w(DECISIONS+0x196,2,n)
        else:
            self.put(FW+0x6c8,words(n+1,DECISIONS,head,n))
        for i,(ip,v) in enumerate(sorted(rules,key=lambda t:int(IP(t[0])))):
            slot = DECISIONS+40*((i+(head or 0))%(n+1))
            self.put(slot if head is not None else DECISIONS+0x168+4*i,IP(ip).packed)
            self.w(slot+32 if head is not None else DECISIONS+32*i+24,1,v)

    def stake(self,p,base,selection):
        limit,items = selection
        n = len(items)
        self.put(p,words(int(limit is not None),limit or 0,n+1,base,n,n,0,0,0))
        for i,(k,v) in enumerate(sorted(items)):
            a = base+40*((i+n)%(n+1))
            self.put(a,bytes.fromhex(k))
            self.w(a+24,8,v)

    def make(self,q):
        chain,local,entries,head,current,history,hh,excluded,other,pairs,rules,rh,report = q
        self.start([0,0])
        self.put(x.HEAP_BASE+0x50000,self.materialized)
        self.install(pairs,rules,rh)
        self.table([[k,v] for k,v,_ in entries],head)
        self.put(C+0xd0,self.raw(STATE+0xe58,32))
        for i,(_,v,ip) in enumerate(sorted(entries)):
            a = CONFIG+8+88*i if head is None else CONFIG+112*((head+i)%(1+len(entries)))+24
            assert self.raw(a+60,20).hex()==v
            self.put(a+56,IP(ip).packed)
        self.make_set(C+0x180,EXCLUDED,excluded)
        self.make_set(C+0x2f0,CLONED,other)
        self.stake(C,CURRENT,current)
        n = len(history)
        self.put(C+0x48,words(n+1,HISTORY,hh,n))
        for i,row in enumerate(history):
            a = HISTORY+80*((i+hh)%(n+1))
            self.w(a,8,i)
            self.stake(a+8,HISTORY+0x1000+i*0x1000,row)
        self.put(LOCAL,bytes([int(local is not None)])+(bytes.fromhex(local) if local else bytes(20)))
        m = self.machine
        self.report,self.queried,self.answers,self.missing = None,[],[],None
        m.run(BUILD,{x.RDI:INIT,x.RSI:chain,x.RDX:C,x.RCX:LOCAL})
        raw = self.output(INIT)
        m.run(FILTER,{x.RDI:RESULT,x.RSI:INIT,x.RDX:chain,x.RCX:FW,x.R8:int(report)})
        assert self.r(FW+0x6a8,8)==0
        return [raw,self.output(RESULT),self.queried,self.answers,self.missing,self.report]

    def output(self,a):
        cap,p,h,n = [self.r(a+i,8) for i in (0,8,16,24)]
        def walk(node,height):
            length = self.r(node+0x112,2)
            assert length<=11
            for i in range(length+1):
                if height:
                    yield from walk(self.r(node+0x118+8*i,8),height-1)
                if i<length:
                    yield [self.raw(node+8+i*20,20).hex(),str(IP(self.raw(node+0xe4+i*4,4)))]
        if cap==NIL:
            rows = list(walk(p,h))
            assert len(rows)==n>64
        else:
            assert h==0 and n<=64
            rows = [[self.raw(p+i*24,20).hex(),str(IP(self.raw(p+i*24+20,4)))] for i in range(n)]
        fields = [self.addresses(a+i) for i in (32,56,80)]
        fields[1] = [key(i).hex() for i in fields[1]]
        return [rows,*fields]
