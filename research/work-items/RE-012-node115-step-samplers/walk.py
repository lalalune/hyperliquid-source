"""Read the grouping walk with flat, wrapped or one-leaf inputs."""
from samplers import x, require, STATE, NODE, WIDTH, CONFIG, EMPTY
import struct

MAP = CONFIG+0x6000
PAIRS = CONFIG+0x6400
POINTERS = CONFIG+0x7800
SP = x.STACK_TOP-0x2000
WALKS = [(0x5b29a18,0x5b29e27),(0x5b2a278,0x5b2a687)]


class Walk(x.Machine):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.memory.statics = im.relative().copy()
        self.real = {0x5140660,0x513c970,0x5b70cf0,0x5b926e0}
        self.calls = {0x4dc46c0:self.lookup,0x4dc2420:self.lookup,
                      0x4da50b0:self.value,0x4da4e80:self.value}
        self.slots = {0x6355830:self.allocate,0x635de30:self.free}
        self.slots[im.relative()[0x64df498]] = lambda m: None

    def lookup(self,m):
        require(m.regs[x.RSI]==SP+0x50,'group map')
        self.entry = m.regs[x.RDI]
        self.day = m.regs[x.RDX]&x.MASK[4]
        m.regs[x.RAX] = self.entry

    def value(self,m):
        require(m.regs[x.RDI]==self.entry,'entry read')
        if self.day not in self.days:
            self.days.append(self.day)
            n = len(self.days)
            m.memory.put_bytes(SP+0x50,struct.pack('<4Q',11,MAP,0,n))
            m.memory.put_bytes(MAP+32*(n-1),struct.pack('<4Q',self.day,11,PAIRS+0x100*n,0))
        m.regs[x.RAX] = MAP+32*self.days.index(self.day)+8

    def allocate(self,m):
        size = m.regs[x.RDI]
        require(self.allocated==0 and size==8*max(4,len(self.days)),'pointer allocation')
        self.allocated = size
        m.regs[x.RAX] = POINTERS

    def free(self,m):
        require(m.regs[x.RDI]==POINTERS and m.regs[x.RSI]==self.allocated and self.allocated>0,
                'pointer release')
        ptrs = [m.memory.read(POINTERS+8*i,8)-MAP for i in range(len(self.days))]
        self.collected.append(ptrs)
        self.allocated = 0

    def walk(self,kind,rows,seconds,head=None):
        pc,end = WALKS[kind]
        m = self.memory
        m.reset(0x8000)
        self.days,self.collected,self.allocated = [],[],0
        n = len(rows)
        require(n<=11,'leaf bound')
        if head is None:
            m.put_bytes(STATE,struct.pack('<4Q',1<<63,NODE,0,n))
            m.write(NODE+(0x1a82,0x1a2a)[kind],2,n)
        else:
            m.put_bytes(STATE,struct.pack('<4Q',11,NODE,head,n))
        for i,(key,day,total) in enumerate(rows):
            if head is None:
                k = NODE+(0x1a28,0x1a2c)[kind]+WIDTH[kind]*i
                v = NODE+608*i
            else:
                k = NODE+616*((head+i)%11)
                v = k+8
            m.write(k,WIDTH[kind],key)
            m.write(v+0x240,4,day)
            m.write(v+0x200,8,total)
            m.write(v+0x208,8,29)  # distinct calls word for the displacement control
        self.regs = [x.POISON]*16
        self.regs[x.RSP] = SP
        self.regs[x.RBX] = STATE
        m.write(SP+0x130,4,seconds)
        for _ in range(10000):
            if pc==end:
                break
            if pc not in self.cache:
                self.cache[pc] = x.decode(self.read_code,pc)
            self.steps += 1
            self.seen.add(pc)
            pc = self.step(self.cache[pc])
        require(pc==end and self.regs[x.RSP]==SP and not self.allocated,'walk end')
        groups = {}
        for i,day in enumerate(self.days):
            base = MAP+i*32
            address,n = m.read(base+16,8),m.read(base+24,8)
            groups[day] = [(m.read(address+16*j,8),m.read(address+16*j+8,WIDTH[kind])) for j in range(n)]
        return groups,self.collected
