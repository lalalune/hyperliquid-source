"""Static selected-path data flow, synthetic stack, scheduler and socket outcomes."""
import sys
from pathlib import Path
from struct import pack

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
import bole_rate115 as x

START = 0x2ae0920
RPC = 0x2ae0100
POLL = 0x2b69d20
BASE = x.HEAP_BASE
OUT, CTX, CLOCK, ERROR, BUF, ARENA = [BASE+i*4096 for i in (2,3,4,5,6,10)]
IP = bytes((192,0,2,19))
INNER = BASE+0x8f0
MAX = (1<<64)-1
BAD = 1<<63
MEMCPY = 0x700000000
FUNCTIONS = {START,RPC,POLL,0x2701770,0x232bc10,0x2e374e0,0x2e37360,
             0x26ff210,0x2e466b0,0x2cd79c0,0x2cd7ac0,0x2dd2980,0x232cd90,
             0x26e5710,0x2cd7bb0,0x2ce1730,0x2e464f0,0x232dae0,0x2b7a0b0,
             0x58225c0,0x5822490,0x5822700,0x5822710}
TLS = {0x2b69d43,0x2ae0e1e,0x2ae0aed}


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


class Poll(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real = FUNCTIONS
        # rol cx,8 and ror cx,8 exchange the same two bytes. Flags are dead.
        for pc in (0x582252d,0x582268b,0x58227db):
            require(self.read_code(pc,4).hex()=="66c1c108","rol cx,8")
            self.cache[pc] = x.Insn(pc,4,"ror",("r",x.RCX),("i",8),2)
        self.r = self.memory.read
        self.w = self.memory.write
        self.raw = self.memory.bytes_at
        self.memory.statics.update({0x64df508:MEMCPY,0x64e6c38:0x58225c0,
                                    0x64e7f70:0x5822490,0x64e7f78:0x5822700,0x64e7f80:0x5822710,0x64e7f88:0x5822700})
        for pc in TLS:
            require(self.read_code(pc,6).hex()=='64410fb66e48','TLS')
            # TLS state 2 skips lazy setup in both callers.
            self.cache[pc] = x.Insn(pc,6,'mov',('r',x.RBP),('i',2),4)
        self.calls = {0x5c842e0:lambda m:self.result(40,999999999),
                      0x5c84210:self.ignore,0x2b782e0:self.dial,
                      0x2a90a50:self.retry,0x2b7a290:self.write_frame,
                      0x2b788e0:self.read_frame,0x2b41590:self.format_error,
                      0x2aaece0:self.ignore,0x2ab9750:self.drop_stream,
                      0x2aa3f90:self.ignore,0x2a9de10:self.ignore,0x2ab86b0:self.drop_reply,
                      0x26ca410:self.sort}
        self.slots = {MEMCPY:self.copy,ERROR+16:self.ignore}
        self.relocated = {0x64e6c38,0x64e7f70,0x64e7f78,0x64e7f80,0x64e7f88}
        for slot,hook in {0x64df480:self.alloc,0x64df4a0:self.ignore,
                          0x64e0848:lambda m:self.result(0,CLOCK),
                          0x64df6e8:self.fmt,0x64e1358:self.timer,
                          0x64e0f70:self.seconds,0x64e8678:self.sort}.items():
            address = image.relative()[slot]
            self.memory.statics[slot] = address
            self.relocated.add(slot)
            self.slots[address] = hook

    def args(self):
        return [self.regs[k] for k in (x.RDI,x.RSI,x.RDX,x.RCX)]

    def result(self,rax,rdx=x.POISON):
        self.regs[x.RAX],self.regs[x.RDX] = rax,rdx
        self.keep_rdx = True

    def ignore(self,m):
        self.result(x.POISON)

    def copy(self,m):
        d,s,n,_ = self.args()
        self.memory.copy(d,s,n)
        self.result(d)

    def alloc(self,m):
        n = self.regs[x.RDI]
        self.result(self.nextptr)
        self.nextptr += (n+15)&~15
        require(self.nextptr < BASE+x.HEAP_SIZE,'arena')

    def fmt(self,m):
        dst,pattern,args,_ = self.args()
        require(pattern in (0x4422f7,0x4423df,0x44045c,0x441426),'format')
        content = b''
        if pattern==0x441426:
            require(self.raw(self.r(args,8),4)==IP,'response description IP')
            content = b'gossip response 192.0.2.19'
        self.memory.put_bytes(ERROR+256,content)
        self.memory.put_bytes(dst,pack('<QQQ',len(content),ERROR+256,len(content)))
        self.result(dst)

    def format_error(self,m):
        require(self.regs[x.RDI] in (0x4326d0,0x444d6d),'format error')
        self.result(ERROR)

    def seconds(self,m):
        seconds = x.to_float(self.xmm[0]&MAX)
        require(seconds==(10 if not self.started else 5),'duration')
        self.started.append(seconds)
        self.result(int(seconds),0)

    def event(self,kind):
        self.events += kind
        value = self.script[len(self.events)-1]
        require(value in ('ps' if kind in 'STU' else 'psf'),'outcome')
        return value

    def timer(self,m):
        _,ptr,cx,_ = self.args()
        rpc = ptr==INNER
        require((rpc or ptr==BASE+0x118) and cx==CTX,'timer address')
        require(self.r(ptr+96,8)==(50 if rpc else 45) and self.r(ptr+104,4)==999999999,'deadline')
        self.result(int(self.event('T' if rpc else 'U')=='p'))

    def dial(self,m):
        dst,addr,cx,_ = self.args()
        rpc = addr==INNER+0x278
        require((rpc or addr==BASE+0x188) and cx==CTX,'dial')
        require(self.raw(addr,8)==b'\0\0'+IP+pack('<H',4002 if rpc else 4001),'socket')
        if rpc:
            require(self.r(INNER+0x1c8,8)==self.attempt and self.r(INNER+0x190,8)==MAX,'retry')
        else:
            require(self.dropped==[4002] and self.reply is not None,'order')
        answer = self.event('C' if rpc else 'G')
        self.w(dst,8,{'f':2,'p':3,'s':self.success}[answer])
        self.w(dst+8,8,ERROR if answer=='f' else (4002 if rpc else 4001))

    def retry(self,m):
        ptr,cx,_,_ = self.args()
        require(ptr==INNER+0x298 and self.r(ptr,8)==x.to_bits(2.) and cx==CTX,'retry delay')
        waiting = self.event('S')=='p'
        if not waiting:
            self.attempt += 1
        self.result(int(waiting))

    def write_frame(self,m):
        ptr,cx,_,_ = self.args()
        require(ptr==INNER+0x168 and cx==CTX,'write')
        require(self.r(ptr,8)==0 and self.r(ptr+8,8)==x.to_bits(60.),'default wait')
        require(self.r(ptr+16,8)==INNER+0xa0,'write stream')
        require(self.r(ptr+32,8)==1 and self.raw(self.r(ptr+24,8),1)==b'\1','request')
        answer = self.event('W')
        self.result(int(answer=='p'),ERROR if answer=='f' else 0)

    def read_frame(self,m):
        dst,ptr,cx,_ = self.args()
        require(ptr==INNER+0x188 and cx==CTX and self.r(ptr,8)==INNER+0xa0,'read')
        require(self.r(ptr+8,1)==1 and self.r(ptr+32,8)==10000,'header & limit')
        require(self.raw(self.r(ptr+16,8),self.r(ptr+24,8))==b'gossip response 192.0.2.19','desc')
        answer = self.event('R')
        self.w(dst,8,{'s':len(self.body),'p':BAD+1,'f':BAD}[answer])
        self.w(dst+8,8,ERROR if answer=='f' else BUF)
        self.w(dst+16,8,len(self.body))


    def drop_stream(self,m):
        p = self.regs[x.RDI]
        self.dropped.append(self.r(p+8,8))

    def drop_reply(self,m):
        self.reply = self.r(self.regs[x.RDI],8)
        require(self.reply<5,'decoded tag')

    def sort(self,m):
        # The large vector controls use identical keys throughout.
        ptr,n,_,_ = self.args()
        require(len({self.raw(ptr+24*i,4) for i in range(n)})==1,'sort identity')

    def step(self,row):
        self.last = row.va
        if row.va in FUNCTIONS:
            self.entered.add(row.va)
        return super().step(row)

    def case(self,script,body,success=0,optional=False):
        self.memory.reset()
        self.memory.put_bytes(BUF,body)
        self.memory.put_bytes(BASE,b'\0'+IP)
        self.w(ERROR,8,ERROR+8)
        self.w(ERROR+8,8,ERROR+16)
        self.attempt = 0
        self.nextptr = ARENA
        self.started,self.dropped,self.states = [],[],[]
        self.script,self.body,self.success = script,body,success
        self.events,self.reply,self.entered = '',None,set()
        self.calls[0x24d6e80] = self.ignore
        for _ in range(100):
            self.w(OUT,1,255)
            try:
                self.run(START,{x.RSI:BASE,x.RDI:OUT,x.RDX:CTX})
            except Exception as e:
                raise ValueError(f'{script} {body[:16].hex()} {self.events} after {self.last:x}') from e
            tag,state = self.r(OUT,1),self.r(BASE,1)
            require(tag in (0x2f,0x34,0x44,0x45),'output tag')
            if tag!=0x45:
                require(state==1 and (len(self.events)==len(script) or (optional and tag==0x2f and len(self.events)+1==len(script))),'completion')
                require(self.started==([10] if tag==0x2f else [10,5]),'stages')
                if tag==0x44:
                    require(self.dropped==[4002,4001],'sockets')
                return f'{self.events}\t{tag:02x}'
            require(state==(3 if self.events.endswith('T') else 4),'continuation')
            self.states.append((state,self.r(INNER+0x138,1) if state==3 else self.r(BASE+0x3aa,1)))
        raise ValueError('unterminated')

