"""Interpret #115 NV channel operations using synthetic shared owners."""
from pathlib import Path
import struct
import sys
import capstone as cs

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-nv-delivery'))
from delivery import (Delivery, F, TIMER, MAX, words, load_image, SHA256)
from staking_listed_set115 import (Insn, RAX, RDI, RSI, RDX, RCX, RBX, RSP, RBP,
                                   R12, R14)

F+=0x4000
W=F+0x4000
TASK=W+0x1000
VT=TASK+32
STATE=TASK+128
OUT=STATE+256
PAIR=OUT+32
OWN=F+0x6000
SLOTS=F+0x80000
CLONE,WAKE,DROP=0x700000001,0x700000002,0x700000003
RECV=F+0x178


class Done(Exception):
    pass


class Bus(Delivery):
    def __init__(self,im):
        super().__init__(im)
        m=self.machine
        self.normal=m.step
        m.step=self.step
        m.slots.update({CLONE:self.clone,WAKE:self.wake,DROP:self.drop})
        m.real.skip.add(0x4ece1f0)
        m.calls[0x4ece1f0]=self.failure
        # Decode the byte lock instructions locally with Capstone. The
        # shared interpreter normally decodes only wide cmpxchg.
        md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
        md.detail=True
        self.locks={}
        regs='rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15'.split()
        for pc in [0x5964590,0x5963aa0,0x5963c70,0x59640e0,0x59d6520,0x5969290,
                   0x5a82670,0x5a806f0,0x5ce57c0]:
            _,end=im.exact_fde(pc)
            for op in md.disasm(m.read_code(pc,end-pc),pc):
                if op.mnemonic!='lock cmpxchg' or op.operands[0].size!=1:
                    continue
                addr,src=op.operands
                base=regs.index(op.reg_name(addr.mem.base))
                index=regs.index(op.reg_name(addr.mem.index)) if addr.mem.index else None
                mem=('m',base,index,addr.mem.scale,addr.mem.disp,False)
                reg={'cl':RCX,'sil':RSI,'r13b':13,'r14b':14,'bl':RBX,'dl':RDX,'bpl':RBP,
                     'dil':RDI,'r15b':15,'r12b':12,'r8b':8}[op.reg_name(src.reg)]
                self.locks[op.address]=Insn(op.address,op.size,'cmpxchg',mem,('r',reg),1)
        m.cache.update(self.locks)

    def clone(self,m):
        tag=m.regs[RDI]
        self.events.append('clone'+str(tag))
        m.regs[RAX]=VT
        m.regs[RDX]=tag
        m.keep_rdx=True

    def wake(self,m):
        assert self.memory.read(self.shared+40,1)==0
        self.events.append('wake'+str(m.regs[RDI]))

    def drop(self,m):
        assert self.memory.read(self.shared+40,1)==0
        self.events.append('drop'+str(m.regs[RDI]))

    def failure(self,m):
        assert (m.regs[RDI],m.regs[RSI])==(0x93b8fe,28)
        self.events.append('rejected')
        m.regs[RAX]=OUT

    def sleep(self,m):
        assert self.memory.read(STATE+0x68,1)==2
        assert m.regs[RSI]==0
        self.events.append('delay'+str(m.regs[RDX]))
        self.memory.put_bytes(m.regs[RDI],words(0,TIMER)+bytes(0x60))
        self.memory.write(TIMER,8,2)

    def poll_timer(self,m):
        m.regs[RAX]=0

    def warn(self,m):
        fmt=m.regs[RDI]
        read=self.memory.read
        if fmt==0x430c9f:
            n=read(read(read(m.regs[RSI]+48,8),8),8)
            self.events.append('lost'+str(n))
        else:
            assert fmt==0x43bf66,hex(fmt)
            self.events.append('closed')

    def step(self,op):
        m=self.machine
        pc=op.va
        self.pc=pc
        r=m.regs
        sp=r[RSP]
        read=self.memory.read
        put=self.memory.put_bytes
        if pc==self.interleave:
            # Suspend at a lock-free boundary. Dispatch the producer on
            # another stack frame and restore the suspended registers.
            if self.suspended is None:
                assert not read(self.shared+40,1)
                self.suspended=(r.copy(),m.xmm.copy(),m.cf,m.zf,m.of,m.sf)
                self.stage('t')
                m.push(pc)
                r[RDI],r[RSI],r[RDX]=OUT,W+0x98,PAIR
                return 0x5963aa0
            assert read(OUT,8)==0 and read(OUT+8,8)==1
            self.sent+=1
            r[:],m.xmm,m.cf,m.zf,m.of,m.sf=self.suspended
            self.suspended=self.interleave=None
        if pc==0x5a826b5:
            if self.mode=='setup':
                return 0x5a860f2
            assert self.mode=='poll'
            if not self.pending:
                return 0x5a86db9
        if pc==0x5a861e2:
            self.shared=r[RBP]
            raise Done
        if pc==0x5a80709:
            if self.mode=='close':
                return 0x5a81239
            r[RDI],r[RSI],r[RDX]=sp+0xf0,W+0x98,PAIR
            return 0x5a80ede
        if pc==0x5a80ef1:
            assert read(sp+0xf0,8)==0 and read(sp+0xf8,8)==1
            self.sent+=1
            raise Done
        if pc==0x5a80fee:
            assert read(sp+0xf0,8)==1 and r[RAX]==OUT
            raise Done
        if pc==0x5a8128a:
            assert read(self.shared+0x50,1)==1
            raise Done
        if pc==0x5a86efb:
            put(sp+8,words(r[RBP],r[R12]))
            r[RBP]=r[R14]=0
            return 0x5a86f6d
        if pc==0x5a86f90:
            assert read(r[RSI],8)==RECV
        if pc==0x5a8724f:
            pair=r[RCX],r[RAX]
            index=self.owners[pair]
            self.events.append('row'+str(index))
            self.delivered=pair
            self.pending=False
            raise Done
        if pc in (0x5a850f3,0x5a84ac8):
            assert read(self.shared+0x38,8)==0
            self.pending=False
            self.ended=True
            raise Done
        return self.normal(op)

    def invoke(self,mode,pc,f):
        self.mode=mode
        self.machine.cache.update(self.locks)
        try:
            result=self.machine.run(pc,{RDI:f,RSI:TASK})
            if mode=='poll':
                assert result&255==1 and self.memory.read(F+0x1a5,1)==4
                assert self.memory.read(F+0x1f8,1)==3
                self.pending=True
                self.events.append('pending')
            else:
                assert mode in ('release','cancel'),mode
        except Done:
            pass
        except Exception:
            print(mode,self.sent,hex(self.pc),self.events[-4:])
            raise

    def start(self):
        self.reset()
        self.suspended=self.interleave=None
        self.owners={}
        self.sent=0
        self.pending=self.ended=False
        self.events=[]
        self.samples=0
        self.times=(0,)
        self.top=SLOTS
        put=self.memory.put_bytes
        put(F,bytes(0x3100))
        put(F+0x118,words(STATE+0x90,STATE))
        put(STATE,bytes(256))
        put(W,bytes(0x920))
        put(TASK,words(TASK+8,VT,1))
        put(VT,words(CLONE,WAKE,0,DROP))
        self.invoke('setup',0x5a82670,F)
        read=self.memory.read
        assert read(RECV,8)==self.shared and read(RECV+8,8)==0
        put(W+0x98,words(self.shared))
        self.base=read(self.shared+16,8)
        assert self.memory.bytes_at(self.shared+24,16)==words(1024,1023)
        for i in range(1024):
            ptr=self.base+i*48
            assert read(ptr+8,8)==read(ptr+32,8)==0
            assert read(ptr+40,8)==((i-1024)&MAX)

    def stage(self,kind):
        index=len(self.owners)
        a=OWN+index*32
        assert a+32<SLOTS
        pair={'t':(0,a),'b':(a,0),'a':(a,a+16)}[kind]
        self.owners[pair]=index
        self.memory.put_bytes(a,words(2,1,2,1))
        self.memory.put_bytes(PAIR,words(*pair))

    def send(self,kind):
        self.stage(kind)
        self.invoke('send',0x5a806f0,W)

    def poll(self,task=1):
        self.memory.write(TASK+16,8,task)
        self.delivered=None
        self.invoke('poll',0x5a82670,F)
        if self.delivered:
            self.memory.put_bytes(OUT,words(*self.delivered))
            self.invoke('release',0x5956b80,OUT)

    def close(self):
        self.invoke('close',0x5a806f0,W)

    def cancel(self):
        assert not self.pending
        self.invoke('cancel',0x5969290,RECV)

    def check(self):
        read=self.memory.read
        assert read(self.shared+0x30,8)==self.sent
        assert read(self.shared+0x28,1)==0
        used=set()
        for i in range(1024):
            ptr=self.base+i*48
            assert read(ptr,1)==0
            if read(ptr+8,8):
                pair=struct.unpack('<QQ',self.memory.bytes_at(ptr+16,16))
                assert read(ptr+32,8)==1 and read(ptr+40,8)==self.owners[pair]
                used.add(pair)
        for pair in self.owners:
            for addr in pair:
                if addr:
                    assert read(addr,8)==1+int(pair in used)
        return len(used)
