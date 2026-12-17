"""Offline traversal of the NV publisher and synchronous replay receive."""
from pathlib import Path
import sys
import struct
import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'tools'))
import staking_listed_set115 as x

# Receiver descriptor, NV state, channel, count owner and synthetic runtime.
DESC,STATE,Q,COUNT,TLS,PARK,OUT,SLOT,SEG,DATA = (
    x.HEAP_BASE+n for n in (0,0x100,0x400,0x600,0x2000,0x2100,0x2200,0x2300,0x2400,0x10000))
TX,BLOCK,RECV,DROP = 0x5a8897c,0x5a81945,0x5ab6df0,0x5a3a150
PUSH,POP = 0x581b0c0,0x581a100
LAST,END = 0x5a3a1e0,0x581c6c0
FRAME = x.STACK_TOP-0x2000
MAX = 2**64-1


def words(*args):
    return struct.pack('<'+'Q'*len(args),*args)


class Sent(Exception):
    pass


class Pipe(x.SetRun):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.r,self.w,self.put = self.memory.read,self.memory.write,self.memory.put_bytes
        m = self.machine
        self.step1,m.step = m.step,self.step
        self.ops = {}
        md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
        for start in (0x5a81650,0x5a82670,RECV,PUSH,POP,0x5a516f0,DROP,0x5aab4c0,LAST,END):
            _,end = im.exact_fde(start)
            blob = m.read_code(start,end-start)
            parts = list(md.disasm(blob,start))
            assert sum(op.size for op in parts)==end-start
            for op in parts:
                pc = op.address
                self.ops[pc] = op
                if start==RECV and op.bytes[0]==0x64:
                    row = x.decode(m.read_code,pc+1)
                    assert row.op in ('mov','movzx','cmp') and row.size+1==op.size
                    for field in ('a','b'):
                        v = getattr(row,field)
                        if v and v[0]=='m':
                            assert not v[-1]
                            setattr(row,field,v[:4]+(v[4]+TLS,False))
                    row.va,row.size = pc,op.size
                    m.cache[pc] = row
        assert m.read_code(0x581b0d1,6).hex()=='f04c0fc17708'
        m.cache[0x581b0d1] = x.Insn(0x581b0d1,6,'reserve',x.R14)
        assert m.read_code(0x581c6d0,6).hex()=='f0480fc14708'
        m.cache[0x581c6d0] = x.Insn(0x581c6d0,6,'reserve',x.RAX)
        assert m.read_code(0x5aab505,9).hex()=='f0410fb08f88010000'
        m.cache[0x5aab505] = x.Insn(0x5aab505,9,'cmpxchg',('m',x.R15,None,1,0x188,False),('r',x.RCX),1)
        for pc,hook in [(0x5cfdb90,self.park),(0x5cfd5e0,self.release)]:
            m.real.skip.add(pc)
            m.calls[pc] = hook
        for slot,hook in [(0x64e0518,self.register),(0x64e01e8,self.unlock)]:
            pc = self.memory.statics[slot]
            m.real.skip.add(pc)
            m.slots[pc] = hook

    def start(self):
        self.reset()
        self.top = x.HEAP_BASE+0x60000
        self.first,self.second = {},{}
        self.trace = ''
        self.meet = None
        self.put(Q,words(2,1)+bytes(0x1f0))
        self.put(Q+0x80,words(SEG,0))
        self.put(Q+0x1a0,words(SEG,SEG,0,0,0,1))
        self.put(SEG+0x200,bytes(32))
        self.put(COUNT,words(2,1,0))
        self.put(DESC,words(Q,COUNT,0,0))
        self.put(STATE+0xc8,words(Q,COUNT))
        self.put(TLS,words(TLS))
        self.put(TLS-0x418,words(PARK,1))
        self.put(PARK,words(1,1))
        self.put(TLS-0x1130+0x44,b'\1\x15\2\0\1')

    def register(self,m):
        assert m.regs[x.RDI]==Q+0x100 and self.memory.bytes_at(m.regs[x.RSI],16)==words(0x64c6ef8,PARK+16)
        self.trace += 'W'
        self.arrive('register')

    def park(self,m):
        assert m.regs[x.RDI]==PARK+16
        self.trace += 'P'
        assert self.meet and self.meet[0]=='park'
        self.arrive('park')

    def arrive(self,point):
        if self.meet and self.meet[0]==point:
            _,callback = self.meet
            self.meet = None
            callback()

    def release(self,m):
        assert m.regs[x.RDI]==PARK+16 and self.r(PARK,8)==2
        self.w(PARK,8,1)

    def unlock(self,m):
        assert self.r(Q+0x188,1)==1
        self.w(Q+0x188,1,0)

    def step(self,row):
        pc,m = row.va,self.machine
        self.last = pc
        if pc in (TX,BLOCK):
            m.regs[x.RSP] = FRAME
        if pc in (0x5a87d03,0x5a81a4b,0x5a81c4b):
            raise Sent
        if pc==POP:
            assert m.regs[x.RSI]==Q+0x1a0 and m.regs[x.RDX]==Q+0x80
            self.trace += 'R'
        if pc==PUSH:
            assert m.regs[x.RDI]==Q+0x80 and self.memory.bytes_at(m.regs[x.RSI],16)==self.pair
            self.trace += 'T' if self.tx else 'B'
        if row.op=='reserve':
            assert m.regs[x.RDI]==Q+0x80
            old = self.r(Q+0x88,8)
            self.w(Q+0x88,8,m.add_sub(old,m.regs[row.a],0,8,False))
            m.regs[row.a] = old
            return row.next
        return self.step1(row)

    def send(self,i,tx):
        a = DATA+i*0x100
        b = a+0xc0
        assert b+32 < x.HEAP_BASE+0x60000
        self.put(a,words(2,1))
        self.w(a+0x28,8,(1<<63)+1)
        self.w(a+0x60,8,i)
        self.put(b,words(2,1))
        self.tx = tx
        self.pair = words(0 if tx else a,b)
        self.put(SLOT,self.pair)
        self.first[self.pair] = i
        self.second[i] = b
        try:
            if tx:
                self.machine.run(TX,{x.RBX:STATE,x.R15:b})
            else:
                self.machine.run(BLOCK,{x.R14:STATE,x.RBP:SLOT,x.R15:1<<63})
            raise AssertionError('send exit')
        except Sent:
            return self.r(b,8)==2

    def receive(self):
        assert self.machine.run(RECV,{x.RDI:OUT,x.RSI:DESC})==OUT
        assert self.r(PARK,8)==1 and self.r(TLS-0x1130+0x44,2)==0x1501
        tag = self.r(OUT,8)
        assert tag in (0,1)
        return self.first[self.memory.bytes_at(OUT+8,16)] if tag else None

    def close(self):
        self.machine.run(DROP,{x.RDI:DESC})

    def finish(self):
        self.machine.run(LAST,{x.RDI:STATE+0xc8})


if __name__=='__main__':
    m = Pipe(x.load_image())
    m.start()
    try:
        for i in range(140):
            assert m.send(i,i%2==0)
        print('sent',m.r(COUNT+16,8))
        for i in range(121):
            assert m.receive()==i
        print('left',m.r(COUNT+16,8))
        m.close()
        print('closed',m.r(Q+0x1c0,8),m.send(141,False),m.send(142,True))
    except Exception:
        print('last',hex(m.last),m.trace[-18:],flush=True)
        raise
