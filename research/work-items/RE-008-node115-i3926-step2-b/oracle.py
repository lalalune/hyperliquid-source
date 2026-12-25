"""Offline interpretation of just the walk, pending ring search, insert and drop."""
import sys
import hashlib
sys.path.insert(0, 'tools')
import x86_115 as x

WALK, RING, INSERT, DROP = 0x2e20b00, 0x24c5ba0, 0x1c89780, 0x246fa80
MAX = (1 << 64) - 1
QC = (1 << 63) + 1
BASE = x.HEAP_BASE

def check(ok, reason):
    if not ok:
        raise ValueError(reason)

def key(i):
    return bytes(31) + bytes([i])

def cases():
    for tree in range(2):
        for kind in range(3):
            for n in [0, 10, 11, 12, 96]:
                for end in range(11):
                    yield tree, kind, n, end
    yield 2, 0, 0, 0   # absent tree root
    yield 3, 0, 0, 0   # absent key before a larger leaf key

class Trace(x.Machine):
    """Fetch only from the four supplied extents. No fallback to another image."""
    def __init__(self, sections, patch):
        super().__init__(None)
        self.sections = sections
        self.patch = patch or {}
        self.trace = hashlib.sha256()
        self.branches = {}
        self.decisions = []
        self.entries = {addr:0 for addr in sections}

    def read_code(self, va, count):
        for start, body in self.sections.items():
            if start <= va < start + len(body):
                window = bytearray(body[va-start:va-start+count])
                for addr, value in self.patch.items():
                    if va <= addr < va + len(window):
                        window[addr-va] = value
                return window
        raise ValueError(hex(va))

    def step(self, row):
        if row.va in self.entries:
            self.entries[row.va] += 1
            self.trace.update(row.va.to_bytes(8,'little'))
        pc = super().step(row)
        if row.op == "jcc" and WALK <= row.va < WALK + len(self.sections[WALK]):
            bit = int(pc == row.target)
            self.branches.setdefault(row.va,[0,0])[bit] += 1
            self.decisions.append((row.va,bit))
        return pc


def run(data, case, patch=None, boundary=None):
    tree, kind, count, end = case
    machine = Trace(data, patch)
    m = machine.memory
    m.reset(0x40000)
    out, store, cert, table = BASE, BASE+0x100, BASE+0x500, BASE+0x1000
    events, live, nodes = [], {}, []
    def allocate(vm):
        size = vm.regs[x.RDI]
        check(size in (368,464), size)
        if boundary == 'oom':
            vm.regs[x.RAX] = 0
            return
        addr = BASE + 0x20000 + len(nodes)*512
        live[addr] = size
        nodes.append(addr)
        events.append('+'+str(size))
        vm.regs[x.RAX] = addr
    def release(vm):
        ptr, size, flags = (vm.regs[r] for r in (x.RDI,x.RSI,x.RDX))
        check(live.pop(ptr) == size and flags == 0, 'free shape')
        events.append('-'+str(size))
    def copy(vm):
        a,b,n = (vm.regs[r] for r in (x.RDI,x.RSI,x.RDX))
        vm.trace.update(b"C"+n.to_bytes(8,"little"))
        m.copy(a,b,n)
        vm.regs[x.RAX] = a
    def compare(vm):
        check(vm.regs[x.RDX] == 32, 'comparison width')
        a,b = [m.bytes_at(vm.regs[r],32) for r in (x.RDI,x.RSI)]
        vm.trace.update(b"M"+a+b)
        vm.regs[x.RAX] = ((a>b)-(a<b)) & MAX
    def slow(vm):
        check(vm.regs[x.RDI] == 0x64f01d8 and vm.regs[x.RSI] == 1, 'once arguments')
        events.append('once')
    machine.real = {RING, INSERT, DROP}
    machine.slots = {0x64df480:allocate,0x64df4a0:release,0x64df508:copy,
                     0x64df568:copy,0x64dfb50:compare,0x64df9f0:slow}
    # Two isolated ABI probes. No native allocation failure is requested.
    class AllocationFailure(Exception):
        pass
    def oom(vm):
        check((vm.regs[x.RDI],vm.regs[x.RSI])==(8,368),'allocation failure ABI')
        raise AllocationFailure
    def beyond(vm):
        vm.regs[x.RAX],vm.regs[x.RDX] = 0,13
        vm.keep_rdx = True
    if boundary == 'index':
        machine.real.remove(RING)
        machine.calls[RING]=beyond
    if boundary == 'oom':
        machine.slots[0x64df490] = oom
    m.statics = {slot:slot for slot in machine.slots}
    m.statics[0x64f01d8] = 0 if end==6 else 3
    m.put_bytes(cert+72, key({8:0,9:14}.get(end,12)))
    m.write(store+0x2c8,8,{5:MAX,10:MAX-1}.get(end,3))
    m.write(store+0x2d0,8,{3:3,7:2,8:3}.get(end,4))
    def block(at,i):
        # Only 12, 7 and 2 lie on the intended chain.
        tx = list(range(count,0,-1)) if i==12 else (
            list(range(1,count+2)) if i==7 else [222])
        ptr = BASE+0x8000+i*4096
        m.put_bytes(ptr,b''.join(map(key,tx)))
        for index,v in enumerate([len(tx),ptr,len(tx)]):
            m.write(at+8*index,8,v)
        parent = 7 if i==12 else ([2,14,2,0,0,2,14,0,2,2,2][end] if i==7 else 0)
        r = (MAX if end in (5,10) else 5) if i==12 else (1 if i==2 and end==2 else (2 if i==2 else 4))
        m.write(at+0x18,8,QC if kind==0 else 0)
        m.write(at+0xa8,8,QC if kind==1 else 0)
        m.write(at+(0x50 if kind==0 else 0xa0),8,r)
        m.put_bytes(at+(0x68,0x60,0xf0)[kind],key(parent))
        if kind:
            m.write(at+0x48,8,0)
            if kind==2:
                m.put_bytes(at+0x60,key(15))
    if tree==2:
        header = [1<<63,0,0,0]
    elif tree:
        # A separator with two leaves, logical in-order keys 1..13.
        header = [1<<63,table,1,13]
        right = (8,9,10,11,13,14) if tree==3 else range(8,14)
        for j,keys in enumerate(([7],range(1,7),right)):
            node=table+j*0x1400
            m.write(node+0x1192,2,len(keys))
            for p,i in enumerate(keys):
                m.put_bytes(node+32*p,key(i))
                block(node+0x168+376*p,i)
        for j in range(2):
            m.write(table+0x1198+8*j,8,table+(j+1)*0x1400)
    else:
        header = [16,table,10,13]
        for i in range(1,14):
            row=table+408*((10+i-1)%16)
            m.put_bytes(row,key(i))
            block(row+32,i)
    for j,v in enumerate(header):
        m.write(store+0x208+8*j,8,v)
    machine.step_limit=600000
    try:
        machine.run(WALK,{x.RDI:out,x.RSI:store,x.RDX:cert})
    except AllocationFailure:
        check(boundary=='oom' and not live, 'unexpected failure')
        return dict(stop='allocation failure',align=8,size=368,decisions=machine.decisions)
    check(boundary!='oom','expected allocation failure')
    def collect(ptr,height):
        check(ptr in live and live.pop(ptr)==(464 if height else 368),'shape')
        n=m.read(ptr+0x16a,2)
        check(0<n<=11, 'node count')
        keys=[]
        for i in range(n+1):
            if height:
                keys.extend(collect(m.read(ptr+0x170+8*i,8),height-1))
            if i<n:
                keys.append(m.bytes_at(ptr+32*i,32))
        return keys
    tag=m.read(out,1)
    check(tag in [0,1], 'tag')
    if tag:
        result=[m.bytes_at(out+1,32)]
    else:
        n=m.read(out+24,8)
        result=collect(m.read(out+8,8),m.read(out+16,8)) if n else []
        check(len(result)==n and result==sorted(set(result)), 'set contents')
    check(not live and all(k[:31]==bytes(31) for k in result),'unaccounted storage or key bytes')
    return dict(tag=tag,keys=[k[-1] for k in result],events=events,
                steps=machine.steps, trace=machine.trace.hexdigest(),
                entries=list(machine.entries.values()),branches=machine.branches,
                decisions=machine.decisions)
