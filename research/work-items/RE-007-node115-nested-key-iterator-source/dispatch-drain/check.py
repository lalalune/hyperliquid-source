"""Static normal returns through both snapshots and heap operations."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector-growth"))
import check as g

t = g.t
pop, push, outer, inner = 0x4ecae60, 0x4ecb990, 0x57f4ac0, 0x57f36b0
visits = [0x5a17dd0, 0x5a18550, 0x5a18190, 0x5a18840]
layout = struct.Struct("<QiII20s")


class Drain(g.Collection):
    return_offset = 0x5e1

    def copy(self, m):
        self.cursor = m.regs[t.RSI]
        assert m.regs[t.RDX] == 288
        m.memory.put_bytes(m.regs[t.RDI], m.memory.bytes_at(self.cursor, 288))
        m.regs[t.RAX] = m.regs[t.RDI]

    def compare(self, m):
        assert m.regs[t.RDX] == 20
        a, b = [m.memory.bytes_at(m.regs[r], 20) for r in (t.RDI, t.RSI)]
        m.regs[t.RAX] = ((a > b)-(a < b)) & t.U64

    def extend(self, m):
        p = m.regs[t.RDI]
        mem = m.memory
        cap, old, length = [mem.read(p+i, 8) for i in (0, 8, 16)]
        assert cap == length and p != self.base
        new = max(4, cap*2)
        ptr = self.arena.allocate(new*40)
        if cap:
            assert self.held.pop(old) == cap*40
            mem.put_bytes(ptr, mem.bytes_at(old, cap*40))
            mem.put_bytes(old, b'\xdd'*(cap*40))
        self.held[ptr] = new*40
        self.write_words(p, (new, ptr))

    def release(self, m):
        assert self.held.pop(m.regs[t.RDI]) == m.regs[t.RSI] and not m.regs[t.RDX]

    def alloc(self, m):
        super().alloc(m)
        self.held[self.ptr] = self.sizes[-1]

    def visit(self, m):
        owner, addr, key, tag, a, b = [m.regs[r] for r in
                                      (t.RDI, t.RSI, t.RDX, t.RCX, t.R8, t.R9)]
        assert owner == self.base
        mem = m.memory
        x = mem.read(addr, 1)
        assert mem.bytes_at(addr, 20) == bytes([x])*20
        self.trace.append(f"v{x}/{key}/{mem.read(tag,8)}/{a}/{b}/{mem.read(owner+16,8)}")
        mem.write(tag, 8, 0)
        self.write_words(owner+56, (t.TREE_MARKER, 0, 0, 0))
        if self.mode & 8 and x != 9:
            self.write_words(owner+24, (t.TREE_MARKER, 0, 0, 0))

    def inner_header(self, collection, phase):
        h = super().inner_header(collection, phase)
        if phase:
            for i in range(5):
                p = h[1]+(0x60+i*104 if h[0] == t.TREE_MARKER else ((i+h[2]) % h[0])*112+8)
                self.machine.memory.write(p, 8, t.U64 if i % 2 == 0 else 0)
        return h

    def run(self, index, n, mode):
        m = self.machine
        mem = m.memory
        mem.reset(0x10000)
        self.arena = t.NestedArena(mem)
        self.base = self.arena.allocate(88)
        self.mode, self.sizes, self.held = mode, [], {}
        self.trace = [str(n), str(mode)]
        wanted = t.U64 if mode & 4 else 0
        t.filter_word = lambda k, salt=0: wanted
        self.queue = self.arena.allocate(40*max(1, n))
        self.write_words(self.base, (max(1, n), self.queue, 0))
        m.real |= frozenset([pop, push, outer, inner, *g.collectors])
        for slot, hook in [(0x64dfb50, self.compare), (0x64df4a0, self.release),
                           (0x64e5c18, self.extend)]:
            mem.statics[slot] = t.MARK_BASE+slot
            m.slots[t.MARK_BASE+slot] = hook
        tmp = self.arena.allocate(40)
        for i in range(n):
            mem.put_bytes(tmp, layout.pack(i*3 % 7, (1, -2, 3)[i%3], i%2, i%5, bytes([i%5])*20))
            m.run(push, {t.RDI: self.base, t.RSI: tmp})
        keys = range(1, 6)
        if mode & 2:
            child = t.InnerCollection("ring", keys, capacity=6, head=4)
        else:
            child = t.InnerCollection("tree", tree=t.Node([(k.to_bytes(20,"big"), 0) for k in keys]))
        pairs = [(bytes([x])*20, child) for x in range(1, 4)]
        if mode & 1:
            live = t.OuterCollection("ring", pairs, capacity=4, head=3)
        else:
            live = t.OuterCollection("tree", pairs, t.Node([(k, 0) for k, _ in pairs]))
        self.write_words(self.base+24, self.outer_header(live, 1))
        first = t.InnerCollection("ring", range(2), capacity=2, head=1)
        groups = t.OuterCollection("ring", [(bytes([9])*20, first)], capacity=1)
        self.write_words(self.base+56, self.outer_header(groups, 0))
        m.calls[visits[index]] = self.visit
        m.seen.clear()
        start = 0x5a164d0+index*0x640
        m.run(start, {t.RDI: self.base, t.RSI: wanted, t.RDX: 123, t.RCX: 456})
        length = mem.read(self.base+16, 8)
        assert not self.held and pop in m.seen and start+self.return_offset in m.seen
        assert (push in m.seen) == bool(length)
        for i in range(length):
            k, d, s, ns, addr = layout.unpack(mem.bytes_at(self.queue+i*40, 40))
            assert addr == addr[:1]*20
            self.trace.append(f"r{addr[0]}/{k}/{d}/{s}/{ns}")
        return " ".join(self.trace)


if __name__ == "__main__":
    print(t.SHA256)
    for va in [pop, push, outer, inner, *[0x5a164d0+i*0x640 for i in range(4)]]:
        start, end = g.image.exact_fde(va)
        data = g.raw(start, end-start)
        print(hex(start), len(data), hashlib.sha256(data).hexdigest(), data.hex())
    expected = subprocess.check_output([sys.argv[1]], text=True).splitlines()
    assert len(expected) == 112
    for index in range(4):
        rig = Drain()
        total = returns = 0
        digest = hashlib.sha256()
        for line in expected:
            n, mode = map(int, line.split()[:2])
            actual = rig.run(index, n, mode)
            assert actual == line, (actual, line)
            total += line.count(" v")-2
            returns += line.count(" r")
            digest.update((actual+"\n").encode())
            if index == 0 and n == 17 and mode in (0, 7, 8):
                print(actual)
        print(index, len(expected), total, returns, digest.hexdigest())
        base = 0x5a164d0+index*0x640
        for offset, before, after, mode in [(0x4d2, 0x75, 0x74, 0), (0x4e0, 0xc0, 0xc8, 3)]:
            site = base+offset
            assert g.raw(site, 1) == bytes([before])
            bad = Drain({site: after}).run(index, 17, mode)
            assert bad != expected[80+mode]
            print("mutation", hex(site), hex(before), hex(after), bad)
