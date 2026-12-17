"""Trace the event allocation inside dispatch, including failed realloc."""
from pathlib import Path
import hashlib
import runpy
import subprocess
import sys

prev = runpy.run_path(str(Path(__file__).resolve().parents[1]/"event-handoff/check.py"))
Boundary, d, g, t, sha = (prev[k] for k in ("Boundary","d","g","t","sha"))
slots = (0x64e5a28,0x64e4f88)
helpers = (0x59630a0,0x5962310)
error = 0x64df498


class Null(Exception):
    pass


class Growth(Boundary):
    def setup_vector(self,m):
        cap = self.initial
        ptr = self.arena.allocate(cap*self.stride) if cap else 8
        self.write_words(self.events,(cap,ptr,self.prefix))
        self.prefix_bytes = b'Z'*(self.prefix*self.stride)
        if self.prefix_bytes:
            m.memory.put_bytes(ptr,self.prefix_bytes)
        m.real |= set(helpers)
        for slot,helper in zip(slots,helpers):
            m.memory.statics[slot] = helper
        m.memory.statics[error] = t.MARK_BASE+error
        m.slots[t.MARK_BASE+error] = self.failure

    def alloc(self,m):
        if m.regs[t.RDI] >= 4*696:
            return self.event(m,0,m.regs[t.RDI])
        super().alloc(m)

    def move(self,m):
        if m.regs[t.RDI] == m.memory.read(self.events+8,8):
            return self.event(m,m.regs[t.RDI],m.regs[t.RSI])
        super().move(m)

    def event(self,m,old,size):
        mem = m.memory
        assert helpers[self.spot] in m.seen and g.grow in m.seen
        self.event_header = mem.bytes_at(self.events,24)
        cap,ptr,length = d.struct.unpack("<QQQ",self.event_header)
        assert cap==length and ptr==(old or 8)
        assert len(self.calls)==length-self.prefix+1
        assert m.regs[t.R15]==8
        if size != max(4,cap*2)*self.stride:
            raise ValueError(size)
        self.sizes_seen.append(f"{cap}.8.{size}")
        self.before = mem.bytes_at(old,cap*self.stride) if old else b""
        if len(self.sizes_seen)==self.fail_at:
            self.null_size = size
            m.regs[t.RAX] = 0
            return
        new = m.regs[t.RAX] = self.arena.allocate(size)
        if old:
            mem.put_bytes(new,self.before)
            mem.put_bytes(old,b'\xdd'*len(self.before))

    def failure(self,m):
        assert (m.regs[t.RDI],m.regs[t.RSI])==(8,self.null_size)
        assert m.memory.bytes_at(self.events,24)==self.event_header
        old = m.memory.read(self.events+8,8)
        assert not self.before or m.memory.bytes_at(old,len(self.before))==self.before
        raise Null

    def trial(self,index,cap,prefix,skip,fail):
        self.initial,self.prefix,self.fail_at = cap,prefix,fail
        self.sizes_seen = []
        try:
            line = self.case(index,10000,skip,3)
        except Null:
            line = self.project("null"+str(self.null_size))
        mem = self.machine.memory
        cap,ptr,n = d.struct.unpack("<QQQ",mem.bytes_at(self.events,24))
        assert not prefix or mem.bytes_at(ptr,len(self.prefix_bytes))==self.prefix_bytes
        line += f" | {cap} {n} "+",".join(self.sizes_seen)
        for i in range(prefix,n):
            p = ptr+i*self.stride
            line += " "+".".join(str(mem.read(p+k,w)) for k,w in
                                 [(0,8),(8,1),(128,8),(152,8),(171,1),(172,1)])
        return line


class Limit(Exception):
    pass


def limit(stride,old):
    # The stub pointer is never dereferenced. Stop at realloc or the
    # error hook, before attempting to materialize the payload.
    rig = Boundary()
    m = rig.machine
    rig.setup(1,1)
    vector = rig.arena.allocate(24)
    rig.write_words(vector,(old,8,old))
    header = m.memory.bytes_at(vector,24)

    def request(m):
        assert m.regs[t.RDI]==8
        raise Limit("request "+str(m.regs[t.RSI]))

    def overflow(m):
        assert m.regs[t.RDI]==0
        raise Limit("overflow")

    for slot,handler in [(g.realloc,request),(error,overflow)]:
        m.memory.statics[slot] = t.MARK_BASE+slot
        m.slots[t.MARK_BASE+slot] = handler
    try:
        m.run(helpers[int(stride==712)],{t.RDI:vector})
    except Limit as exc:
        assert m.memory.bytes_at(vector,24)==header
        return f"limit {stride} {old} {exc}"
    raise AssertionError("missing boundary")


if __name__ == "__main__":
    print(t.SHA256)
    rel = g.image.relative()
    for slot in (*slots,error,g.malloc,g.realloc):
        print(hex(slot),hex(rel[slot]))
    assert tuple(rel[s] for s in slots)==helpers
    for va in (*helpers,g.grow):
        a,b = g.image.exact_fde(va)
        print(hex(a),hex(b),g.raw(a,b-a).hex())
    lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
    for line in lines[:6]:
        stride,old = map(int,line.split()[1:3])
        assert limit(stride,old)==line
        print(line)
    lines = lines[6:]
    assert len(lines)==160
    for i,pc in enumerate((0x5a180c1,0x5a187cb,0x5a18481,0x5a18abb)):
        a,b = g.image.exact_fde(d.visits[i])
        assert a<=pc<b and g.raw(pc,2)==b"\xff\x15"
        assert pc+6+int.from_bytes(g.raw(pc+2,4),"little",signed=True)==slots[i%2]
        print(hex(a),hex(b),hex(pc-12),g.raw(pc-12,49).hex())
        digest = hashlib.sha256()
        errors = calls = requests = 0
        for line in lines:
            args = list(map(int,line.split()[:5]))
            if args[0]!=i:
                continue
            rig = Growth()
            got = " ".join(map(str,args))+rig.trial(*args)
            assert line==got,(args,line[-280:],got[-280:])
            digest.update((line+"\n").encode())
            calls += len(rig.calls)
            errors += " null" in got
            requests += len(rig.sizes_seen)
            if args[1:]==[3,3,1,2]:
                print("null sample",rig.event_header.hex(),sha(rig.before),got)
        print(i,calls,errors,requests,digest.hexdigest())
        addr = helpers[i%2]+46
        assert g.raw(addr,1)==bytes([0xb8+16*(i%2)])
        try:
            Growth({addr:0xc0}).trial(i,3,3,1,0)
        except ValueError as exc:
            assert exc.args==(6*704,)
            print("rejected",hex(addr),exc.args)
        else:
            raise AssertionError("undetected stride mutation")
