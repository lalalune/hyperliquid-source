"""Evaluate the two listener continuations, ordered map, connection log and Peers reply."""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(1,str(HERE.with_name('RE-012-node115-gossip-child-status')))
from child import Report, TASK, PEERS, WRITER, SOURCE, CLONE, BUF, x, require
from check_files import timestamp
from publication import COPY

MARK, LOG, FRAME = 0x4fac470, 0x4e40010, 0x50e9340
CLAIM, RELEASE, MEMBER, LENGTH = 0x4fac710, 0x4fb52e0, 0x4fac7e0, 0x4fac6a0
OWNER, TOKEN, STATE = TASK+0x600, TASK+0x680, TASK+0x1000
LABEL = b'marking node_ip as verified'
LOCKS = {
    # Instruction bytes, base register, displacement, observed value, replacement
    0x4fac48e:('f00fb04e10',x.RSI,16,0,1),0x4fac4c9:('f00fb00b',x.RBX,0,1,0),
    0x4fac4e1:('f0490fb14e10',x.R14,16,0,8),0x4fac634:('f0480fb10b',x.RBX,0,8,0),
    0x4fac72d:('f0490fb14f10',x.R15,16,0,8),0x4fac77b:('f0480fb10b',x.RBX,0,8,0),
    0x4fb52f7:('f0480fb14e10',x.RSI,16,0,8),0x4fb53aa:('f0480fb10b',x.RBX,0,8,0),
    0x4fac81c:('f0480fb10b',x.RBX,0,0,16),0x4fac6d2:('f0480fb14b10',x.RBX,16,0,16),
    0x4fac8ec:('f0480fc10b',x.RBX,0,16,0),0x4fac6e5:('f0480fc14b10',x.RBX,16,16,0),
}
# Enter with a ready tick, exit at select re-entry, pending or error propagation.
SITES = [(0x2ad0245,0x2ad019d,0x2ad0416,0x2ad051f),
         (0x2ad426d,0x2ad41c5,0x2ad443e,0x2ad4532)]


class Listener(Report):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.real.update({MARK,LOG,FRAME,0x57fafd0,0x4dccf20,0x4da6c80,0x57ec1b0,0x58132d0,
                          0x4da86a0,0x51f3e20,0x4c42ed0,0x4d35b60,0x4d24790})
        self.real.update({0x5155ec0,0x5b9f6f0,0x4f3fd80,0x4f6d1e0,0x4cbd730,0x4d58320,0x4c93c20})
        self.memory.statics[0x64df568] = COPY
        self.calls.update({0x2ae0920:self.verify_peer,0x2ac07c0:self.drop_check})
        # The six signed key comparison instructions are outside the
        # shared evaluator's supported set. Decode only these register forms.
        for pc,code in {0x57fb012:'480fbec0',0x57fb08b:'0fbec8',0x57fb11c:'0fbec9',
                        0x4fac882:'4d0fbec9',0x4dcd217:'4d0fbed2',0x4fac552:'4d0fbed2'}.items():
            n = len(code)//2
            op = self.read_code(pc,n)
            require(op.hex()==code,'signed byte comparison')
            rex = op[0] if n==4 else 0
            dst = (op[-1]>>3 & 7) + (rex & 4)*2
            src = (op[-1]&7) + (rex & 1)*8
            self.cache[pc] = x.Insn(pc,n,'signed_byte',('r',dst),('r',src),8 if rex else 4)
        for pc,(encoding,*_) in LOCKS.items():
            size = len(encoding)//2
            require(self.read_code(pc,size).hex()==encoding,'lock instruction')
            self.cache[pc] = x.Insn(pc,size,'claim_lock')
        require(self.read_code(0x4fac75e,4).hex()=='f049ff07','retain claim')
        self.cache[0x4fac75e] = x.Insn(0x4fac75e,4,'retain')

    def step(self,row):
        pc = row.va
        if row.op=='signed_byte':
            self.put(row.a,row.width,(self.get(row.b,1)^128)-128)
            return row.next
        if row.op=='claim_lock':
            _,reg,delta,old,new = LOCKS[pc]
            log = (old|new)==1
            addr = self.regs[reg]+delta
            width = 1 if log else 8
            require(addr==(WRITER if log else PEERS)+16,'lock target')
            require(self.read((PEERS if log else WRITER)+16,1)==0,'nested lock')
            require(self.read(addr,width)==old,'lock word')
            v = self.regs[x.RCX]&x.MASK[width]
            if old==16:
                self.memory.write(addr,width,self.add_sub(old,v,0,width,False))
                self.regs[x.RCX] = old
            else:
                self.add_sub(self.regs[x.RAX]&x.MASK[width],old,0,width,True)
                require(self.zf,'uncontended CAS')
                self.memory.write(addr,width,v)
            require(self.read(addr,width)==new,'lock result')
            self.events.append(('output' if log else 'table')+('+' if new else '-'))
            return row.next
        if row.op=='retain':
            require(self.regs[x.R15]==PEERS,'claim retained')
            self.memory.write(PEERS,8,self.add_sub(self.read(PEERS,8),1,0,8,False))
            return row.next
        if pc==0x4fac629:
            self.events.append('mark')
        return super().step(row)

    def literal(self,m):
        vec,p,n,_ = self.args()
        if self.raw(p,n)==LABEL:
            self.append(vec,LABEL)
            self.regs[x.RAX] = 0
            return
        super().literal(m)

    def verify_peer(self,m):
        out,p,_,_ = self.args()
        require(p==STATE+0x1288 and self.read(p,1)==0 and self.raw(p+1,4)==self.ip,'verify input')
        self.events.append('verify')
        self.memory.write(out,1,self.tag)

    def drop_check(self,m):
        require(self.regs[x.RDI]==STATE+0x1288,'completed check')
        self.events.append('drop')

    def tick(self,site,tag,prior,selector=3):
        pc,again,pending,error = SITES[site]
        self.tag = tag
        self.memory.write(STATE+0x1250,8,prior)
        self.memory.write(STATE+0x1258,2,0x101)
        self.store_bytes(STATE+0x1268,self.ip)
        self.memory.write(STATE+0x11c8,1,selector)
        self.memory.write(STATE+0x11b0,8,PEERS)
        self.memory.write(STATE+0x11d8,8,WRITER)
        self.regs = [x.POISON]*16
        self.regs[x.RBX] = STATE
        self.regs[x.RSP] = stack = x.STACK_TOP-0x4000
        for _ in range(50000):
            if pc in (again,pending,error):
                require(self.regs[x.RSP]==stack,'continuation stack')
                return (again,pending,error).index(pc),self.read(STATE+0x1250,8)
            if pc not in self.cache:
                self.cache[pc] = x.decode(self.read_code,pc)
            self.seen.add(pc)
            self.steps += 1
            pc = self.step(self.cache[pc])
        raise ValueError('listener step bound')

    def setup(self,kind,rows,ip,time):
        self.memory.reset()
        self.ip,self.key = ip,int.from_bytes(ip,'little')
        self.events,self.live,self.cursor,self.line = [],{},CLONE,None
        self.now = time[1]
        self.times = {time[1]:time[0].encode()}
        self.memory.write(WRITER+16,1,0)
        self.memory.write(self.stream+0xaa,1,0)
        self.store_bytes(PEERS,struct.pack('<3Q',2,1,0))
        self.memory.write(OWNER,8,PEERS)
        self.layout(PEERS+24,SOURCE,kind,rows)

    def claim(self):
        self.run(CLAIM,{x.RDI:TOKEN,x.RSI:OWNER,x.RDX:self.key})
        ptr = self.read(TOKEN,8)
        require(ptr in (0,PEERS) and self.read(PEERS,8)==2+int(bool(ptr)),'retained flag')
        if ptr:
            require(self.raw(TOKEN+8,4)==self.ip,'claim key')
        return int(bool(ptr))

    def release(self):
        self.memory.write(TOKEN,8,PEERS)
        self.store_bytes(TOKEN+8,self.ip)
        self.run(RELEASE,{x.RDI:TOKEN})

    def snapshot(self):
        self.events = []
        require(not self.live,"live JSON output")
        count = self.run(LENGTH,{x.RDI:OWNER})
        found = self.run(MEMBER,{x.RDI:OWNER,x.RSI:self.key})&255
        owner,request,result,slot,encoder,out = (TASK+i for i in (0x800,0x880,0x900,0xa00,0xb00,0xc00))
        self.memory.write(owner+8,8,PEERS)
        self.memory.write(request,8,1)
        self.memory.write(slot,8,result)
        self.run(0x5a5dbc0,{x.RDI:result,x.RSI:owner,x.RDX:0x0100007f,x.RCX:request})
        require(self.read(result,8)==4 and self.read(result+32,8)==count,'reply length')
        self.store_bytes(encoder+16,struct.pack('<3Q',0x10000,BUF,0))
        self.run(0x5aaa810,{x.RDI:out,x.RSI:slot,x.RDX:encoder})
        require(self.read(out,8)==8 and self.read(PEERS+16,8)==self.read(WRITER+16,1)==0,'release')
        return count,found,self.raw(BUF,self.read(encoder+32,8))
