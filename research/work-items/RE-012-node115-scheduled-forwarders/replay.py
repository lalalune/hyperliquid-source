"""Static traversal of the three #115 workers and their date and timer arithmetic."""
from pathlib import Path
from struct import pack
from datetime import date
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'tools'))
import bole_rate115 as x

WORKERS = (0x2e071c0,0x2e075f0,0x5a71040)
REAL = {*WORKERS,0x162a290,0x2d4f790,0x5a2f550,0x2d4f8b0,0x5a2f760}
TASK,COUNT,OUTPUT,INBOX,OUTBOX,TIMER,ITEM = (x.HEAP_BASE+i*0x400 for i in range(7))


def require(test,msg):
    if not test:
        raise ValueError(msg)


class Forward(x.Machine):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.real = REAL
        self.r,self.w,self.raw,self.write = self.memory.read,self.memory.write,self.memory.bytes_at,self.memory.put_bytes
        rel = im.relative()
        self.slots_used = {0x64e0990:0x1629690,0x64e0fc0:0x162a290,0x64e1758:0x15d6ef0,
                           0x64e13a0:rel[0x64e13a0],0x64e0858:rel[0x64e0858]}
        require(all(rel[s]==v for s,v in self.slots_used.items()),'slots')
        self.memory.statics.update(self.slots_used)
        self.slots.update({0x1629690:self.now,rel[0x64e13a0]:self.arm,rel[0x64e0858]:self.poll_timer})
        self.calls = dict.fromkeys((0x2dddbb0,0x2dd7b20,0x2dde4b0,0x2dd8a20,0x2dfec10,
                                    0x5a52490,0x5a406d0,0x5a55620),self.drop)
        self.calls.update({0x2ce0f40:self.recv,0x2cddeb0:self.recv,0x2ced920:self.send,
                           0x2cee110:self.send,0x581b4b0:self.queued})
        for pc,code,op,arg in [(0x2d4f933,'490fa5f0','shld_cl',0),(0x5a2f7e3,'490fa5f0','shld_cl',0),(0x162a39a,'48f7ea','wide',0),
                               (0x5a711f6,'f0490fb18ec0010000','cas',0x1c0),
                               (0x5a71227,'f0490fb18e10010000','cas',0x110),
                               (0x5a712a1,'48c7c1d0eeffff','receive',0)]:
            size = len(code)//2
            require(self.read_code(pc,size).hex()==code,op)
            self.cache[pc] = x.Insn(pc,size,op,arg)
        for pc in (0x2e073df,0x2e077f4,0x5a713d5,0x5a711c1,0x5a7137a,0x5a714d9,0x5a714ea,
                   0x5a71500,0x5a715b8,0x2d4faff,0x5a2f9af):
            require(self.read_code(pc,1)==b'\xf0','atomic')
            # No competing writer in this projection.
            inner = x.decode(self.read_code,pc+1)
            require(inner.op in ('inc','dec','sub'),'atomic op')
            self.cache[pc] = x.Insn(pc,inner.size+1,'atomic',inner)

    def stamp(self,value):
        calendar,time = value.split('T')
        year,month,day = map(int,calendar.rsplit('-',2))
        leapyear = 2000+year%400
        ordinal = date(leapyear,month,day).timetuple().tm_yday
        packed = year*8192+ordinal*16+self.r(0x46be3b+year%400,1)
        h,m,sec = map(int,time.split('.')[0].split(':'))
        nano = int((time.partition('.')[2]+'0'*9)[:9])
        if sec==60:
            sec,nano = 59,nano+10**9
        return pack('<iII',packed,h*3600+m*60+sec,nano)

    def drop(self,m):
        self.drops.append(self.regs[x.RDI])

    def receive(self,dst):
        current = self.rows[self.index]
        if current[0]:
            current[0] -= 1
            self.trace.append('r')
            return True
        if len(current)==1:
            self.trace.append('E')
            self.write(dst,bytes(32))
            return False
        _,self.waits,due,self.sample = current
        self.index += 1
        self.trace.append('R')
        self.payload = ITEM+self.index*16
        self.w(self.payload,8,2)
        self.write(dst,due+bytes(4)+pack('<QQ',self.payload,~self.payload&x.MASK[8]))
        if self.kind==2:
            self.w(OUTBOX+0x1c0,8,int(self.fail==self.index))
        return False

    def recv(self,m):
        dst = self.regs[x.RDI]
        self.w(dst,1,int(self.receive(dst+8)))
        self.regs[x.RAX] = dst

    def now(self,m):
        self.trace.append('N')
        self.write(self.regs[x.RDI],self.sample)

    def arm(self,m):
        dst,secs,nanos = (self.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        self.trace.append(f'W{secs}.{nanos&0xffffffff:09d}')
        self.write(dst,pack('<QQ',0,TIMER)+bytes(96))
        self.w(TIMER,8,2)
        self.regs[x.RAX] = dst

    def poll_timer(self,m):
        pending = self.waits>0
        self.trace.append('t' if pending else 'T')
        self.waits -= int(pending)
        self.regs[x.RAX] = int(pending)

    def send(self,m):
        p = self.regs[x.RSI]
        if self.kind==0:
            require(self.r(p+8,8)==(~self.payload&x.MASK[8]),'tail')
            p = self.r(p,8)
        require(p==self.payload and self.regs[x.RDX]==0x6451b10,'retained value')
        self.trace.append(f'S{self.index}')
        self.regs[x.RAX] = self.reject if self.fail==self.index else 5

    def queued(self,m):
        require(self.regs[x.RSI]==self.payload,'inline send')
        self.trace.append(f'S{self.index}')

    def step(self,row):
        self.last = row.va
        if row.op=='atomic':
            return super().step(row.a)
        if row.op=='shld_cl':
            shift = self.regs[x.RCX] & 63
            self.regs[x.R8] = ((self.regs[x.R8]<<shift)|(self.regs[x.RSI]>>(64-shift))) & x.MASK[8]
            return row.next
        if row.va in (0x2e074a6,0x2e078b5,0x5a7149d):
            require(self.read_code(row.va,4).hex()=='f20f2ace','signed nanos')
            n = self.regs[x.RSI] & 0xffffffff
            self.set_low(1, x.to_bits(float((n^0x80000000)-0x80000000)))
            return row.next
        if row.op=='wide':
            a,b = (self.regs[i] for i in (x.RAX,x.RDX))
            high = 1<<63
            v = ((a^high)-high)*((b^high)-high)
            self.regs[x.RAX],self.regs[x.RDX] = v&x.MASK[8],(v>>64)&x.MASK[8]
            return row.next
        if row.op=='cas':
            slot = self.regs[x.R14]+row.a
            old = self.r(slot,8)
            self.zf = old==self.regs[x.RAX]
            if self.zf:
                self.w(slot,8,self.regs[x.RCX])
            else:
                self.regs[x.RAX] = old
            return row.next
        if row.op=='receive':
            if self.receive(self.regs[x.RSP]+0x18):
                return 0x5a7162f
            self.regs[x.R12] = INBOX
            return 0x5a71372
        if row.va==0x5a714d4:
            require(self.regs[x.RSI]==self.payload,'inline closed')
            self.trace.append(f'S{self.index}')
        if row.va==0x162a290:
            self.deltas += 1
        return super().step(row)

    def evaluate(self,case,reject=0):
        k,fail,close,*records = case
        self.kind,self.fail,self.index,self.reject = int(k),int(fail),0,reject
        self.trace,self.rows,self.drops,self.deltas = [],[],[],0
        self.memory.reset()
        for field in records:
            r,w,due,now = field.split(',')
            self.rows.append([int(r),int(w),self.stamp(due),self.stamp(now)])
        self.rows.append([int(close)])
        state = TASK+(0x69 if self.kind==0 else 0x61)
        rx = TASK+(0x20 if self.kind==0 else 0)
        tx = TASK+(0x40 if self.kind==0 else 0x38)
        self.w(state,1,0)
        self.write(rx,pack('<QQ',INBOX,COUNT))
        self.write(tx,pack('<QQ',OUTBOX,OUTPUT))
        self.w(COUNT,8,2)
        self.w(COUNT+16,8,len(records))
        self.w(OUTPUT+16,8,0)
        self.w(INBOX+0x1c0,8,len(records)*2)
        self.w(OUTBOX+0x110,8,1)
        for _ in range(100):
            status = self.run(WORKERS[self.kind],{x.RDI:TASK,x.RSI:0x55550000})&255
            if status==0:
                require(self.r(state,1)==1 and self.drops[-2:]==[rx,tx],'terminal release')
                require(self.r(COUNT+16,8)==len(records)-self.index,'input accounting')
                if self.kind==2:
                    require(self.r(OUTPUT+16,8)==self.index-int(self.index==self.fail!=0),'send accounting')
                return k+'\t'+'|'.join(self.trace)
            require(status==1 and self.r(state,1)=={'t':4,'r':3}[self.trace[-1]],'suspended state')
            self.trace.append('P')
        raise ValueError('worker did not finish')
