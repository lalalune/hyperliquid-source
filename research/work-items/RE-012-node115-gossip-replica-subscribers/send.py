"""Interpret the #115 subscriber loop in the fast replay worker."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-connection-updates'))
from replay import (Relay, x, require, words, pack, unpack, MAX, NIL, CTX, TABLE,
                    ROWS, DATA, HEAP, TLS, RNG, BODY)

FIRST = 0x5a6ef0a
STOP = 0x5a6f8c3
FRAME = x.STACK_TOP-0x700


class Complete(Exception):
    pass


class Subscribers(Relay):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.slots[0x4e09ab0] = self.message
        self.calls[0x5963a10] = self.grow_pairs
        for pc in (0x5a6f22a,0x5a6f2c3,0x5a6f2d5,0x5a6f4a9,0x5a6f5b8,
                   0x5a6f630,0x5a6f64c,0x5a6f668,0x5a6f6e0,0x5a6f6fc,0x5a6f8ae):
            require(self.read_code(pc,1)==b'\xf0','atomic')
            inner = x.decode(self.read_code,pc+1)
            require(inner.op in ('inc','dec','or'),'atomic opcode')
            self.cache[pc] = x.Insn(pc,inner.size+1,'atomic',inner)
        for pc,code,op in [(0x5a6ef95,'f00fb04b10','guard'),
                           (0x5a6f837,'f00fb00f','unlock'),
                           (0x5a6f155,'f0480fc14500','clone'),
                           (0x5a6f1f6,'48f7e9','wide'),
                           (0x5a6f252,'f0490fb195c0010000','send'),
                           (0x5a6f276,'f04d0fc1bd88000000','take'),
                           (0x5a6f4c7,'f0490fb18d10010000','signal')]:
            width = len(code)//2
            require(self.read_code(pc,width).hex()==code,op)
            self.cache[pc] = x.Insn(pc,width,op)

    def grow_pairs(self,m):
        require(self.last==0x5b74bf2 and (m.regs[x.RSI],m.regs[x.RDX],
                m.regs[x.RCX],m.regs[x.R8])==(4,1,8,16),'five selected rows')
        ptr = m.regs[x.RDI]
        require(self.r(ptr,8)==self.r(ptr+16,8)==4,'old length')
        self.memory.copy(self.bump,self.r(ptr+8,8),64)
        self.put_bytes(ptr,words(8,self.bump))
        self.bump += 128

    def message(self,m):
        require(self.events=='N' and m.regs[x.RDI]==FRAME+0x290 and
                self.r(TABLE+16,1)==0,'one clock read before encode and lock')
        self.events += 'P'
        self.owners.append(BODY)
        self.put_bytes(BODY,words(1,1,3,BODY+40,3)+b'abc')
        m.regs[x.RAX] = BODY

    def step(self,row):
        pc,g,op = row.va,self.regs,row.op
        self.last = pc
        if pc==FIRST:
            g[x.RSP] = FRAME
        if pc==STOP:
            raise Complete
        if op in ('guard','send','signal'):
            addr,width,reg = {'guard':(g[x.RBX]+16,1,x.RCX),
                              'send':(g[x.R13]+0x1c0,8,x.RDX),
                              'signal':(g[x.R13]+0x110,8,x.RCX)}[op]
            require(self.r(addr,width)==g[x.RAX]&x.MASK[width],'uncontended')
            self.w(addr,width,g[reg])
            self.zf = True
            return row.next
        if op in ('clone','take'):
            addr,reg = (g[x.RBP],x.RAX) if op=='clone' else (g[x.R13]+0x88,x.R15)
            old = self.r(addr,8)
            self.w(addr,8,self.add_sub(old,g[reg],0,8,False))
            g[reg] = old
            if op=='clone':
                require(addr==BODY and self.r(TABLE+16,1)==1 and not self.removed,'attempt')
                self.attempts.append(g[x.RBX])
            return row.next
        if pc==0x5a6f1a0:
            require(g[x.RSI]==FRAME+0x3ec and self.raw(FRAME+0x3e8,12)==self.sample,'sample')
        return super().step(row)

    def send(self,peers,sample=(2024,60,86399,999999999),draws=(),head=9,index=31):
        self.memory.reset()
        self.events = ''
        self.attempts,self.removed,self.owners,self.frees = [],[],[],[]
        self.peers,self.index,self.head,self.bump = {},index,head,HEAP
        year,day,seconds,nanos = sample
        self.sample = pack('<iII',year*8192+day*16+self.r(0x46be3b+year%400,1),seconds,nanos)
        self.w(CTX+0x650,8,TABLE)
        self.put_bytes(TLS,words(RNG))
        self.put_bytes(RNG,words(2,1)+pack('<64I',*(list(draws)+[0]*(64-len(draws))))+words(0))
        self.put_bytes(TABLE,words(2,1,0,10,ROWS,head,len(peers)))
        self.w(FRAME+0x28,8,CTX)
        self.w(FRAME+0x228,8,NIL+1)
        for i,(conn,group,closed) in enumerate(peers):
            self.row(i,(conn,i+1,group,8,[],closed),head)
            slot = ROWS+(head+i)%10*176
            chan = self.peers[conn]
            self.put_bytes(slot+128,words(chan+0x800,chan+0xa00))
            self.put_bytes(chan+0x800,words(2,1))
            self.w(chan+0x9c8,8,2)
            self.put_bytes(chan+0xa00,words(2,1))
        try:
            self.run(FIRST,{x.R15:CTX})
            raise AssertionError('unexpected return')
        except Complete:
            pass
        require(self.r(TABLE+16,1)==0 and self.r(RNG,8)==2,'release')
        sent = []
        for conn in self.attempts:
            chan = self.peers[conn]
            segment = chan+0x400
            success = conn not in self.removed
            require(self.r(chan+0x210,8)==int(success) and self.r(chan+0x1c0,8)==1+int(success)
                    and self.r(chan+0x88,8)==index+int(success),'sender counts')
            require(self.r(segment+0x310,8)==int(success)<<(index%32),'publication bit')
            if success:
                dst = segment+index%32*24
                require(self.r(dst+16,8)==BODY,'shared bytes')
                packed,s,n = unpack('<iII',self.raw(dst,12))
                y,ordinal = packed>>13,(packed>>4)&511
                require(packed&15==self.r(0x46be3b+y%400,1),'year flags')
                sent.append([conn,[y,ordinal,s,n]])
        require(self.r(BODY,8)==len(sent),'message references')
        live = [self.r(ptr,8) for ptr in self.contents(TABLE+24,176)]
        return dict(events=self.events,attempts=self.attempts,sent=sent,removed=self.removed,
                    live=live,drawn=self.r(RNG+0x110,8))


if __name__=='__main__':
    run = Subscribers(x.load_image())
    try:
        for rows in [[],[(1,0,False)],[(1,1,False),(2,0,False),(3,0,True)]]:
            print(run.send(rows),flush=True)
    except Exception:
        print(hex(run.last),run.events,run.attempts,run.removed,flush=True)
        raise
