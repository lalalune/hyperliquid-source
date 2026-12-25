"""MIT. Static forward map update starting immediately after reverse insertion."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
T = x.HEAP_BASE
MASTER, LABEL, RESULT, TABLE, CTRL = (T+i for i in (256, 320, 512, 1024, 4096))
VECTORS, STRINGS, ALLOC = T+8192, T+65536, T+100000
H = (53 << 57) + 30
MEMCPY = 0xfeed0100
CALLS = (0x47177c0, 0x4717bc0, 0x3ee6c20, 0x3ec6a20, 0x141e750, 0x43bbb80, 0x43bd550)
SLOTS = {0x64df710: 0x141e750, 0x64e6088: 0x43bbb80, 0x64df480: 0x6355830,
         0x64df588: 0x635a7a0}


def words(*args):
    return struct.pack('<'+'Q'*len(args), *args)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def owner(i):
    return bytes(49 ^ int(j == i) for j in range(20))


class Stop(Exception):
    pass


class Forward(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = set(CALLS)
        self.calls[0x4717440] = self.fixed
        for slot, va in SLOTS.items():
            require(image.relative()[slot] == va, 'GOT')
        self.memory.statics.update(SLOTS)
        self.memory.statics[0x64df508] = MEMCPY
        self.slots.update({0x6355830:self.malloc, 0x635a7a0:self.realloc, MEMCPY:self.copy})

    def fixed(self, m):
        require((m.regs[x.RDI], m.regs[x.RSI]) == (1,2), 'map state')
        require(m.memory.bytes_at(m.regs[x.RDX],20) == self.query, 'lookup key')
        m.regs[x.RAX] = H

    def alloc(self, size):
        require(0 < size <= 4096, 'allocation length')
        base = ALLOC + len(self.events)*4096
        self.events.append(size)
        self.regs[x.RAX] = base
        return base

    def malloc(self, m):
        self.alloc(m.regs[x.RDI])

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        require(old in self.sizes and size > self.sizes[old], 'old allocation')
        self.memory.copy(self.alloc(size), old, self.sizes[old])

    def copy(self, m):
        dst, src, size = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require((src,size) == (LABEL,7) and dst == self.clone, 'label copy')
        self.memory.copy(dst,src,size)
        m.regs[x.RAX] = dst

    def step(self, row):
        pc, mem, reg = row.va, self.memory, self.regs
        if pc == 0x366aa89:
            reg[x.RSP] -= 0x128
            mem.put_bytes(reg[x.RSP]+0xd0, self.input)
        if pc == 0x3ee6c97:
            self.checked.append(mem.read(reg[x.R14]-8,8))
        if pc == 0x366aa99:
            out = reg[x.RSP] + 0x30
            require(reg[x.RAX] == out, 'sret pointer')
            if self.hit:
                entry = words(0,T,CTRL-8*self.slot,T+24,H)
            else:
                entry = words(T+24,T,H)+self.query
            require(mem.bytes_at(out,len(entry)) == entry, 'entry variant')
            self.entry = entry.hex()
            if self.fault == 'consumer':
                mem.write(CTRL-8*(self.slot+1),8,self.n)
        if pc == 0x366aaa3:
            require(reg[x.RAX] == self.table + self.index*56, 'vector pointer')
            if not self.hit:
                require(mem.bytes_at(reg[x.RAX],24) == words(0,8,0), 'vacant vector')
        if pc == 0x366aab3:
            self.clone = ALLOC+len(self.events)*4096
        if pc in (0x366ab66,0x3ee6d39,0x4717c42):
            raise Stop(pc)
        return super().step(row)

    def case(self, args, mode='ordinary', fault=None):
        n, hit, length, spare = args
        self.n, self.hit, self.fault = n, hit, fault
        self.index = n-hit
        self.query = owner(self.index if hit else 20)
        self.input = words(33,LABEL,7) + bytes([117])*20 + self.query
        self.events, self.checked, self.sizes = [], [], {}
        self.seen.clear()
        m = self.memory
        m.reset(120000)
        m.put_bytes(MASTER,self.query)
        m.put_bytes(LABEL,b'forward')
        # All synthetic hashes start at bucket 30 of 32. The second SIMD
        # group starts at 14. A deleted slot precedes the last real key.
        gap = mode == 'deleted'
        shift = n-1 if gap else n
        positions = [(30+i+(i>=shift and gap))%32 for i in range(n)]
        self.slot = positions[-1] if hit else (30+shift)%32
        tags = bytearray([255]*32)
        if gap:
            tags[(30+shift)%32] = 128
        if mode == 'full':
            capacity = n
        else:
            capacity = n+1
        self.table = ALLOC if capacity == n and not hit else TABLE
        growth = 28-n-int(gap)
        m.put_bytes(T,words(capacity,TABLE,n,CTRL,31,growth,n,1,2))
        self.sizes[TABLE] = 56*capacity
        for i, slot in enumerate(positions):
            tags[slot] = H >> 57
            m.write(CTRL-8*(slot+1),8,n if fault=='probe' and i==0 else i)
            vec = VECTORS + i*2048 if length+spare else 8
            self.sizes[vec] = (length+spare)*64
            m.put_bytes(TABLE+i*56,words(length+spare,vec,length,H)+owner(i))
            for j in range(length):
                name = ('row%d'%j).encode()
                ptr = STRINGS+i*512+16*j
                m.put_bytes(ptr,name)
                m.put_bytes(vec+64*j,words(len(name),ptr,len(name))+bytes([j])*20+owner(i))
        m.put_bytes(CTRL,tags+tags[:16])
        before = m.bytes_at(T,ALLOC-T)
        try:
            self.run(0x366aa89,{x.R15:T,x.R14:MASTER,x.RBX:RESULT})
        except Stop as e:
            pc = e.args[0]
        else:
            raise ValueError('missing exit')
        if fault:
            dest, loc = (0x3ee6d39,0x647a850) if fault=='probe' else (0x4717c42,0x6493b60)
            require(pc == dest and tuple(self.regs[r] for r in (x.RDI,x.RSI,x.RDX)) == (n,n,loc),
                    'bounds call')
            if fault == 'consumer':
                m.write(CTRL-8*(self.slot+1),8,self.index)
            require(not self.events and before == m.bytes_at(T,ALLOC-T), 'bounds mutation')
            return dict(fault=fault,pc=hex(pc),location=hex(loc),args=[n,n])
        require(pc == 0x366ab66, 'exit')
        require(self.checked == list(range(n)), 'candidate order')
        total = n + 1 - hit
        newcap = max(2*n,n+1) if self.table != TABLE else capacity
        require(m.bytes_at(T,72) == words(newcap,self.table,total,CTRL,31,
                growth-int(not hit and not gap),total,1,2),'map header')
        require(m.bytes_at(T+72,72) == before[72:144], 'reverse map changed')
        slots = bytearray(before[CTRL-T-256:CTRL-T])
        if not hit:
            tags[self.slot] = H >> 57
            start = 248-8*self.slot
            slots[start:start+8] = words(n)
        require(m.bytes_at(CTRL-256,304) == slots+tags+tags[:16], 'index and mirror')
        require(m.bytes_at(RESULT,72) == b'\xa2\x01'+bytes([x.STACK_MARK])*6+self.input,
                'owned result')
        require(m.bytes_at(LABEL,7) == b'forward', 'original')
        require(self.events == ([56*newcap] if self.table != TABLE else [])+[7]+
                ([64*max(4,2*length if hit else 0)] if not hit or not spare else []), 'growth')
        parts = []
        for i in range(total):
            at = self.table+56*i
            cap, base, count, stored = struct.unpack('<4Q',m.bytes_at(at,32))
            user = m.bytes_at(at+32,20)
            require(stored == H and count <= cap <= 32, 'vector descriptor')
            parts.append(f'{user.hex()}/{cap}/{count}/')
            for j in range(count):
                r = base+64*j
                size, ptr, used = struct.unpack('<3Q',m.bytes_at(r,24))
                require(used <= size <= 33, 'label descriptor')
                if i == self.index and j == count-1:
                    require(ptr == self.clone != LABEL, 'stored clone')
                parts.append(f'{m.bytes_at(r+24,40).hex()}{size}:{m.bytes_at(ptr,used).decode()},')
        payload = ''.join(parts)
        # Query the very same live buckets through the caller's earlier get().
        visited = sorted(self.seen)
        visited_indices = self.checked.copy()
        self.checked.clear()
        snapshot = m.bytes_at(T,120000)
        found = self.run(0x4716880,{x.RDI:T,x.RSI:MASTER})
        require(found == self.table+56*self.index and m.bytes_at(T,120000) == snapshot, 'readback')
        order = list(range(n-1)) + [n] if gap and not hit else list(range(total))
        require(self.checked == ([] if total == 1 else order), f'readback order {args} {mode} {self.checked}')
        line = f'{n} {hit} {length} {spare} {total} {self.index} {m.read(RESULT+8,8)} {payload}'
        return dict(args=list(args),mode=mode,entry=self.entry,slot=self.slot,visited=visited_indices,
                    get=self.checked.copy(),growth_left=m.read(T+40,8),allocations=self.events,
                    controls=m.bytes_at(CTRL,48).hex(),result=m.bytes_at(RESULT,72).hex(),
                    vector=hex(found),trace=digest(words(*visited)),logical=line)


