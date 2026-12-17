"""Selected-path static evaluation of a complete #115 monitor iteration."""
from pathlib import Path
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-012-node115-time-lock-selection'))
from replay import (Launch, WORKER, ERROR, BAD, ARENA, CONFIG, TARGETS, COLLECT, require, x)

TASK = x.HEAP_BASE+0x400
SOURCE = x.HEAP_BASE+0x500
ACTIVE = bytes.fromhex('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
SECS,NANOS = 45296,123456789
REAL = {WORKER,0x1778c60,0x1628f50,0x162a9a0,0x16290d0,0x5c84210,
        0x5cda910,0x5cdad40,0x5cda380}
x.SHIFTS[0] = 'rol'


class Finished(Exception):
    pass


class Monitor(Launch):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real = (self.real | REAL) - {COLLECT}
        for pc in (0x5a362b5,0x5a3752c,0x5a382df,0x5a383cc,0x162aa5a):
            require(self.read_code(pc,3).hex()=='48f7e9','imul rcx')
            self.cache[pc] = x.Insn(pc,3,'wide_imul')
        require(self.read_code(0x5a386b0,16).hex()=='66410fc4047a01660f7e842c5c010000','decimal pairs')
        self.cache[0x5a386b0] = x.Insn(0x5a386b0,7,'pair')
        self.cache[0x5a386b7] = x.Insn(0x5a386b7,9,'digits')
        rel = image.relative()
        self.relocated.update({0x64e1378:0x15880c0,0x64e1450:0x15a20a0,0x64e1440:0x15a12e0,
                               0x64e0f30:0x1778c60,0x64e0b40:0x64f0210,
                               0x64e0148:0x5cda910,0x64e0150:0x5cdad40,0x64ecb70:0x5cda380,
                               0x64dfff0:0x1628f50,0x64e0f78:0x162a9a0,0x64e0aa0:0x16290d0,
                               0x64e09b8:0x5ca4d50,0x64e09e8:0x15024a0,0x64e0a28:0x1502b80,
                               0x64df4b0:rel[0x64df4b0],0x64e0998:0x156d7f0,0x64e87e8:0x5bb78f0,
                               **{s:rel[s] for s in [0x64e0970,0x64e00b8,*range(0x64bb230,0x64bb250,8)]}})
        require(all(rel[k]==v for k,v in self.relocated.items()),'GOT')
        self.memory.statics.update(self.relocated)
        self.memory.statics[0x649e448] = rel[0x649e448]
        self.slots[rel[0x649e448]] = self.format_error
        self.memory.statics.update({0x64f01d8:0,0x64f01a8:0,0x64f0198:0,0x64e0b40:SOURCE,
                                    0x64e1248:0x64e1248,0x64e11e8:0x64e11e8})
        self.calls.update({0x50dee20:self.save_record,0x1535930:self.prepare,0x1561970:self.fetch,
                           0x153f900:self.empty,0x15b59e0:self.empty,COLLECT:self.indices,
                           0x50dcaa0:self.record,0x5aa9050:self.message,0x14cbdd0:self.read_error,
                           0x4ddb030:self.issue,0x5c9b5d0:self.good})
        self.slots.update({rel[0x64df4b0]:self.format_error,rel[0x64dfc28]:self.format_error})
        self.slots.update({0x15880c0:self.latest,0x15a20a0:self.candidate,0x15a12e0:self.verify,
                           0x1502b80:self.discard,0x15024a0:self.active,0x5ca4d50:self.read_active,
                           rel[0x64e0970]:self.listing,rel[0x64e00b8]:self.backtrace,
                           0x64e1248:self.clock,0x64e11e8:self.sleep})
        self.day = (2026<<13) | (186<<4) | self.r(0x46be3b+26,1)
        self.time = pack('<III',self.day,SECS,NANOS)

    def latest(self,m):
        chain,p,n,_ = self.args()
        self.trace.append(f'L{chain&255}:{self.raw(p,n).decode()}')
        self.regs[x.RAX] = int(self.remote=='-')
        self.regs[x.RDX] = ERROR if self.remote=='-' else int(self.remote)
        self.keep_rdx = True

    def candidate(self,m):
        dst,arg,chain,p = self.args()
        tag = self.r(arg,1)
        require(tag==self.target+2 and (tag==2 or self.r(arg+1,1)==3),'candidate tag')
        require(self.regs[x.R9]==0,'candidate option')
        self.current = self.r(arg+8,8)
        self.request = f'C{chain&255}:{self.raw(p,self.regs[x.R8]).decode()}:{self.current}'
        fail = self.failure==f'F{self.current}'
        if fail:
            self.trace.append(self.request+'/'+str(self.r(TASK,8)))
        self.w(dst,8,2 if fail else 0)
        self.w(dst+8,8,ERROR)
        self.regs[x.RAX] = dst

    def verify(self,m):
        dst,_,chain,previous = self.args()
        require(chain&255==self.chain,'verification chain')
        self.trace.append(f'{self.request}/{previous}')
        if self.failure==f'V{self.current}':
            self.putraw(dst,pack('<QQ',BAD,ERROR))
        else:
            self.string(dst,b'candidate')
            self.w(dst+24,8,BAD)
            self.putraw(dst+48,ACTIVE+bytes([self.quorum]))
        self.regs[x.RAX] = dst

    def clock(self,m):
        clockid,p,_,_ = self.args()
        require(clockid==0,'realtime')
        self.putraw(p,pack('<QQ',1783254896,NANOS))
        self.regs[x.RAX] = 0

    def number(self,p,n):
        path = self.raw(p,n)
        require(path.startswith(TARGETS[self.target]+b'/') and path.endswith(b'.json'),'record path')
        return int(path.rsplit(b'/',1)[-1][:-5])

    def save_record(self,m):
        record,p,n,loc = self.args()
        require(loc==0x64b8800 and self.raw(record,44)==ACTIVE+self.time,'record content')
        i = self.number(p,n)
        social,quorum = self.raw(record+44,2)
        require(not social,'initial social flag')
        self.trace.append(f'S{i}:{quorum}')
        if self.failure==f'S{i}':
            self.regs[x.RAX] = ERROR
        else:
            self.records[str(i)] = 2*quorum
            self.regs[x.RAX] = 0

    def discard(self,m):
        dst,p,n,_ = self.args()
        require(self.raw(p,n)==b'candidate','candidate cleanup')
        self.trace.append('D')
        self.w(dst,8,0)
        self.regs[x.RAX] = dst

    def prepare(self,m):
        dst,src,_,_ = self.args()
        url = self.raw(self.r(src+16,8),self.r(src+24,8)).decode()
        self.destination = self.raw(self.r(src+32,8),self.r(src+40,8))
        self.trace.append(f'B{url}:{self.destination.decode()}')
        if self.failure=='P':
            self.putraw(dst,pack('<QQ',BAD,ERROR))
        else:
            self.string(dst,b'request')
            self.w(dst+24,8,BAD)
        self.problem = 'b'
        self.regs[x.RAX] = dst

    def fetch(self,m):
        arg,p,n,times = self.args()
        require(self.raw(p,n)==b'shell::wait_retry' and self.regs[x.R8]==3 and
                self.raw(times,24)==pack('<ddd',1,3,10),'retry schedule')
        self.regs[x.RAX] = ERROR if self.failure=='U' else 0

    def read_active(self,m):
        dst,p,n,_ = self.args()
        require(self.raw(p,n)==self.destination,'active path')
        if self.failure=='R':
            self.putraw(dst,pack('<QQ',BAD,2))
        else:
            self.string(dst,b'')
        self.regs[x.RAX] = dst

    def read_error(self,m):
        self.regs[x.RAX] = ERROR

    def listing(self,m):
        dst,p,n,_ = self.args()
        require(self.raw(p,n)==TARGETS[self.target],'active directory')
        self.putraw(dst,bytes(16))

    def empty(self,m):
        dst = self.regs[x.RDI]
        self.putraw(dst,pack('<QQQ',0,0,0))
        self.regs[x.RAX] = dst

    def indices(self,m):
        dst = self.regs[x.RDI]
        rows = sorted(map(int,self.records))
        p = self.reserve(8*len(rows)) if rows else 8
        if rows:
            self.putraw(p,pack('<'+'Q'*len(rows),*rows))
        self.putraw(dst,pack('<QQQ',len(rows),p,len(rows)))
        self.regs[x.RAX] = dst

    def record(self,m):
        dst,p,n,loc = self.args()
        require(loc in (0x64b8798,0x64b8908),'record source')
        i = self.number(p,n)
        code = self.records.get(str(i),255)
        if code==255:
            self.w(dst,8,ERROR)
            self.w(dst+45,1,2)
        else:
            value = bytearray(ACTIVE)
            value[31] ^= (code>>2)&1
            times = [(self.day,SECS,NANOS),(self.day-48,SECS,NANOS),(self.day-48,SECS,NANOS+1),
                     (self.day-48,SECS,NANOS-1),(self.day+16,SECS,NANOS),(0x7fffd6de,86399,0)]
            self.putraw(dst,bytes(value)+pack('<IIIBB',*times[code>>3],code&1,(code>>1)&1))
        self.regs[x.RAX] = dst

    def issue(self,m):
        dst,issues,i,text = self.args()
        msg = self.raw(self.r(text+8,8),self.r(text+16,8))
        if msg.startswith(b'could not load file: '):
            self.issues[i] = 'x'
        else:
            require(msg.startswith(b'Not socially verified.'),'issue template')
            self.issues[i] = 'u'
        self.w(issues+24,8,len(self.issues))
        self.w(dst,8,BAD)
        self.regs[x.RAX] = dst

    def backtrace(self,m):
        self.problem = 'm'
        self.putraw(self.regs[x.RDI],bytes(48))

    def message(self,m):
        fmt,arg,_,_ = self.args()
        if fmt==0x44cc5b:
            require(self.issues and self.r(arg+8,8)==0x4e03b50,'issue map formatter')
            self.w(self.r(arg,8)+24,8,0)
        else:
            self.problem = {0x4482b4:'t',0x433ce4:'n'}[fmt]
        self.regs[x.RAX] = ERROR

    def good(self,m):
        fmt,args,_,_ = self.args()
        require(fmt==0x43b078 and self.r(self.r(args+32,8),8)==0x93aeb0,'success')
        old,new = (self.r(self.r(self.r(args+i,8),8),8) for i in (64,80))
        self.trace.append(f'G{old}/{new}')
        self.regs[x.RAX] = 1

    def active(self,m):
        p,n,path,size = self.args()
        require(self.raw(path,size)==TARGETS[self.target]+b'/active' and
                self.regs[x.R8]==0x64b8860,'active path and location')
        self.trace.append('A'+self.raw(p,n).decode())
        self.regs[x.RAX] = ERROR if self.failure=='W' else 0

    def warn(self,m):
        _,fmt,args,loc = self.args()
        event,template,outer = {
            0x64b8848:('l',0x43e414,0x44bfcb),
            0x64b8830:('v',0x434df5,0x431dbe),
            0x64b8818:('s',0x4442a3,0x431dbe),
            0x64b87b0:('p',0x433d0c,0x43b023),
            0x64b8890:(self.problem,0x4482cd,0x44bfcb),
            0x64b8878:('w',0x44cc3e,0x4425c4),
            0x64b88a8:('I',0x436d1b,0x44bfcb),
        }[loc]
        require(fmt==outer and self.r(self.r(args,8),8)==template,'diagnostic template')
        if event!='p':
            require(self.r(self.r(self.r(args+16,8),8),1)==self.target,'diagnostic target')
        if event in ('s','v','p'):
            event += str(self.r(self.r(self.r(args+(16 if event=='p' else 32),8),8),8))
        elif event=='I':
            event += ','.join(str(i)+self.issues[i] for i in sorted(self.issues))
        self.trace.append(event)

    def sleep(self,m):
        clock,flags,req,rem = self.args()
        require(clock==1 and not flags and req==rem and self.raw(req,16)==pack('<QQ',600,0),'sleep')
        self.regs[x.RAX] = 0

    def step(self,row):
        self.last = row.va
        if row.op=='wide_imul':
            a,b = (self.regs[i] for i in (x.RAX,x.RCX))
            product = ((a^BAD)-BAD)*((b^BAD)-BAD)
            self.regs[x.RAX],self.regs[x.RDX] = product&x.MASK[8],(product>>64)&x.MASK[8]
            return row.next
        if row.op=='rol':
            k = row.b[1]
            value = self.get(row.a,8)
            self.put(row.a,8,(value<<k)|(value>>(64-k)))
            return row.next
        if row.op=='pair':
            pair = self.r(self.regs[x.R10]+self.regs[x.RDI]*2,2)
            self.xmm[0] = (self.xmm[0]&~0xffff0000)|(pair<<16)
            return row.next
        if row.op=='digits':
            self.w(self.regs[x.RSP]+self.regs[x.RBP]+0x15c,4,self.xmm[0])
            return row.next
        if row.va==0x5a35fa0:
            raise Finished()
        if row.va==0x5a373f5:
            require(self.raw(self.regs[x.RSP]+0x80,32)==ACTIVE,'Keccak digest')
        if row.va==0x5a36a9a:
            self.files[self.target] = ','.join(f'f{n}.json' for n in self.records)
        return super().step(row)

    def evaluate(self,row):
        chain,target,last,active,self.remote,q,self.failure,base,files = row
        self.memory.reset()
        self.nextptr = ARENA
        self.chain,self.target,self.quorum = map(int,(chain,target,q))
        self.trace,self.issues,self.problem = [],{},None
        self.records = {} if files=='-' else {pair.split(':')[0]:int(pair.split(':')[1]) for pair in files.split(',')}
        self.putraw(TASK,pack('<QQBB',int(last),int(active),self.chain,self.target))
        self.string(CONFIG+24,b'/fixture/cham')
        self.w(CONFIG+80,4,0)
        self.w(SOURCE+0x1c0,4,0)
        if base=='-':
            self.w(SOURCE+0x130,8,BAD)
        else:
            self.string(SOURCE+0x130,base.encode())
        self.putraw(ERROR,pack('<QQ',ERROR+8,ERROR+8))
        self.exists,self.probes,self.files = [True,True],[0,0],['','']
        self.contents = {t+b'/active':None for t in TARGETS}
        try:
            self.run(WORKER,{x.RDI:TASK})
        except Finished:
            return f'{self.r(TASK,8)}\t{self.r(TASK+8,8)}\t'+'|'.join(self.trace)
        raise ValueError('unexpected worker return')

    def format_error(self,m):
        self.regs[x.RAX] = 0
