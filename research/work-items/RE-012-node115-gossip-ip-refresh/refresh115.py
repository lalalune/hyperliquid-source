"""Evaluate validator peer refresh inside the post-apply #115 sender."""
from pathlib import Path
import sys
import struct

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-computed-ips'))
from ip115 import (Ips, IP, x, key, C, STATE, LOCAL, CONFIG, FW, CURRENT, EXCLUDED,
                   CLONED, BUILD, FILTER, QUERY, words, NIL)
from state115 import CTX, CNT, Q, RANK, SWAP

VIEW = x.HEAP_BASE+0x190000
CLOCK,GATE,RELOAD = 0x1629690,0x154ce40,0x57d27d0
DATE = (2026<<13)|(1<<4)|11
SECOND = 1000000000


class Refresh(Ips):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        m = self.machine
        for pc in (0x4fc7ae4,0x4fc7e75):
            assert m.read_code(pc,5).hex()=='f0480fc107'
            m.cache[pc] = x.Insn(pc,5,'release_reader')
        for pc,hook in [(CLOCK,self.clock),(self.memory.statics[0x64e1020],self.timer)]:
            m.real.skip.add(pc)
            m.slots[pc] = hook
        m.real.skip.add(RELOAD)
        m.calls[RELOAD] = self.reload

    def timer(self,m):
        self.put(m.regs[x.RDI],bytes(0x260))

    def clock(self,m):
        self.events.append('now')
        self.put(m.regs[x.RDI],struct.pack('<III',DATE+self.now//(86400*SECOND)*16,
                                          self.now//SECOND%86400,self.now%SECOND))

    def reload(self,m):
        assert m.regs[x.RDI]==FW+0x6b0 and self.r(FW+0x6a8,8)==8
        self.events.append('reload')
        if self.rules is not None:
            lock = self.raw(FW,0x6c8)
            self.install(self.pairs,self.rules,len(self.rules))
            self.put(FW,lock)
        m.regs[x.RAX] = int(self.rules is not None)

    def step(self,row):
        pc = self.last = row.va
        m = self.machine
        if pc in (0x4dfe756,0x4dfe807):
            return self.step1(row)
        if pc==BUILD:
            assert self.r(FW+0x6a8,8)==0
            assert m.regs[x.RSI]==self.flag and m.regs[x.RDX]==C
            assert self.raw(m.regs[x.RCX],21)==b'\1'+bytes.fromhex(self.local)
            self.events.append('build')
        if pc==FILTER:
            self.events.append('filter')
            self.report_flag = m.regs[x.R8]
        if pc==QUERY:
            assert self.r(FW+0x6a8,8)==16
        if pc in (0x4e06630,0x52409f0):
            assert self.r(VIEW+0x6a8,8)==16
            self.events.append({0x6b0:'map',0x6d0:'excluded',0x6e8:'main',
                                0x700:'other'}[m.regs[x.RDI]-VIEW])
        if pc==0x4fca874:
            assert self.r(VIEW+0x6a8,8)==8 and m.regs[x.RDI]==VIEW+0x6b0
            self.events.append('replace')
        if pc==0x4dfe996:
            assert self.r(VIEW+0x6a8,8)==0
            self.events.append('discard')
        if pc==SWAP:
            assert self.r(VIEW+0x6a8,8)==self.r(FW+0x6a8,8)==0
            self.events.append('schedule')
        return super().step(row)

    def message(self,a):
        assert self.schedule==[[88,89],[],0] and self.r(CNT+16,8)==1
        assert not self.r(a+16,8) and not self.r(a+40,8)
        assert (self.r(a+48,8)==NIL+1)==(self.local is None)
        return self.r(a+144,8)

    def setup(self,local,pairs,initial):
        self.start([88,89])
        self.local,self.pairs = local,pairs
        self.put(x.HEAP_BASE+0x50000,self.materialized)
        self.install(pairs,initial,0)
        self.put(VIEW,bytes(0x800))
        self.w(VIEW+0x128,4,SECOND)
        self.put(VIEW+0x6b0,words(0,1,0,0))
        self.put(CTX+0x278,bytes(24))
        if local:
            self.put(LOCAL,bytes.fromhex(local))
            self.put(LOCAL+24,words(Q,CNT,0,0,0))
            self.machine.run(0x4dfe550,{x.RDI:CTX,x.RSI:LOCAL+24,x.RDX:88,x.RCX:89,
                                       x.R8:RANK,x.R9:LOCAL},[VIEW-16,FW-16])
            assert self.raw(CTX+0x278,12)==struct.pack('<dI',30.,0)
            assert self.raw(CTX+0x290,16)==words(VIEW-16,FW-16)

    def attempt(self,i,q):
        chain,self.now,entries,head,current,excluded,other,self.rules,closed = q
        self.table([[k,v] for k,v,_ in entries],head)
        self.put(C+0xd0,self.raw(STATE+0xe58,32))
        for j,(_,v,ip) in enumerate(sorted(entries)):
            a = CONFIG+8+88*j if head is None else CONFIG+112*((head+j)%(1+len(entries)))+24
            assert self.raw(a+60,20).hex()==v
            self.put(a+56,IP(ip).packed)
        self.make_set(C+0x180,EXCLUDED,excluded)
        self.make_set(C+0x2f0,CLONED,other)
        self.stake(C,CURRENT,current)
        self.report,self.queried,self.answers,self.missing = None,[],[],None
        self.events,self.report_flag = [],None
        _,result,permit,count = self.publish([[],[],i,None,0,closed,[1,0],[1,0],chain])
        assert [permit,count]==([1,0] if closed else [2,1])
        d,s,n = struct.unpack('<III',self.raw(CTX+0x280,12))
        last = (((d-DATE)//16*86400+s)*SECOND+n) if d else None
        return [self.events,last,self.report_flag,self.queried,self.answers,self.report,
                self.output(VIEW+0x6b0),result,count]
