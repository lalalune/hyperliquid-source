"""Static listener slices, both log calls and the release guard with synthetic data."""
from pathlib import Path
from datetime import datetime
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0,str(HERE.with_name('RE-012-node115-gossip-child-verified')))
from flow import Listener, LOCKS, x, require, STATE, WRITER, PEERS, RELEASE, BUF, timestamp

# Additional cmpxchg operations use the same one-byte writer lock as 4fac470.
for a,b,c,d in [(0x2acd808,0x2acd86f,0x2ad05f5,0x2ad068c),
                (0x2ad1707,0x2ad1769,0x2ad4605,0x2ad4699)]:
    LOCKS.update({a:('f0410fb04e10',x.R14,16,0,1),b:('f0410fb00f',x.R15,0,1,0),
                  c:('f0410fb04d10',x.R13,16,0,1),d:('f0410fb00e',x.R14,0,1,0)})
HELLO = [(0x2acd7f2,0x2acd87a),(0x2ad16f1,0x2ad1774)]
BEGIN = [(0x2acf3c7,0x2acf3df),(0x2ad3394,0x2ad33ac)]
END = [(0x2ad05cf,0x2ad06e4),(0x2ad45df,0x2ad46f1)]
DROP = (0x2ad06d0,0x2ad46dd)
FRAMES = {0x2d4d0b0,0x2d4e730,0x25f4170,0x25f6ee0,0x2506050,0x25bf330,
          0x26a71c0,0x25bd380,0x25be0d0,0x25fba40}
REASON = BUF+0x7000
OWNER = STATE+0x3000
U64=(1<<64)-1


class Stream(Listener):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.real.update(FRAMES|{RELEASE})
        self.calls[0x231e050] = self.grow
        for pc in DROP:
            require(self.read_code(pc,4).hex()=='f048ff08','release encoding')
            self.cache[pc] = x.Insn(pc,4,'release_count')

    def step(self,row):
        if row.op=='release_count':
            require(self.regs[x.RAX]==PEERS and self.read(PEERS,8)==2,'outer release')
            self.memory.write(PEERS,8,self.add_sub(2,1,0,8,True))
            self.events.append('release')
            return row.next
        return super().step(row)

    def free(self,m):
        p,n,_,_ = self.args()
        if p==REASON:
            require(self.reason==self.raw(p,n) and self.read(WRITER+16,1)==1,'reason storage')
            self.events.append('free')
        else:
            super().free(m)

    def clock(self,m):
        if self.regs[x.RDI]==STATE+0x126c:
            require(self.read(WRITER+16,1)==0,'start lock')
            self.events.append('start')
            self.store_bytes(STATE+0x126c,self.started)
        else:
            super().clock(m)

    def display(self,m):
        adapter,_,_,args=self.args()
        if self.read(args+8,8)!=0x26a1370:
            return super().display(m)
        pointer=self.read(args,8)
        for _ in range(3):
            pointer=self.read(pointer,8)
        key=self.raw(pointer,12)
        require(key in self.times,'event timestamp')
        self.append(self.read(self.read(adapter,8),8),self.times[key])
        self.regs[x.RAX]=0

    def visit(self,span):
        pc,end=span
        self.regs=[x.POISON]*16
        self.regs[x.RSP]=stack=x.STACK_TOP-0x4000
        self.regs[x.RBX]=STATE
        self.regs[x.R12]=self.regs[x.R15]=len(self.reason)
        self.regs[x.RBP]=REASON
        for _ in range(300000):
            if pc==end:
                require(self.regs[x.RSP]==stack and not self.live,'balanced return')
                return
            if pc not in self.cache:
                self.cache[pc]=x.decode(self.read_code,pc)
            self.seen.add(pc)
            self.steps+=1
            pc=self.step(self.cache[pc])
        raise ValueError('step limit')


    def line_for(self,site,ip,flags,start,now,count,reason):
        rows=[(ip,0,1+((flags>>4)&1))]
        self.setup('ring',rows,ip,now)
        self.reason=reason
        self.started=start[1]
        self.times[self.started]=start[0].encode()
        w=self.memory.write
        w(STATE+0x2158,8,OWNER)
        w(OWNER+0xa8,8,WRITER)
        self.store_bytes(STATE+0x2200,ip)
        w(STATE+0x2206,1,flags&1)
        w(STATE+0x2207,1,flags>>1&1)
        self.visit(HELLO[site])
        require(self.events==['output+','clock','append','output-'],'greeting sequence')
        result=self.line
        if flags&4:
            return result
        self.events=[]
        self.visit(BEGIN[site])
        require(self.read(STATE+0x1250,8)==0 and self.events==['start'],'opening clock')
        if count:
            self.events=[]
            require(self.tick(site,0x44,0)==(0,1),'first verification')
            result+=self.line
        self.events=[]
        self.store_bytes(STATE+0x1268,ip)
        self.store_bytes(REASON,reason)
        w(STATE+0x1250,8,count)
        w(STATE+0x1258,1,flags>>1&1)
        w(STATE+0x11d8,8,WRITER)
        w(STATE+0x1200,8,PEERS)
        self.store_bytes(STATE+0x1208,ip)
        self.visit(END[site])
        expected=['output+','clock','append']+(['free'] if reason else [])
        require(self.events==expected+['output-','table+','table-','release'],'disconnect order')
        result+=self.line
        length,present,reply=self.snapshot()
        require(length==present==int(bool(flags&16)),'live rows')
        require(reply==(b'\1\1\0'+ip+bytes([int(count>0),1]) if present else b'\1\0'),'Peers')
        return result

