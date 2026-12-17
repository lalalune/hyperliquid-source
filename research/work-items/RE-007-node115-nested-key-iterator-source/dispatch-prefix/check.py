"""Interpret four caller prefixes through collection and vector destruction."""
import hashlib
import capstone
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector-growth"))
import check as g

t = g.t
t.filter_word = lambda k, salt=0: 0 if k & 1 else t.U64
free = 0x64df4a0


class End(Exception):
    pass


class Caller(g.Collection):
    def copy(self, m):
        dst, src, length = (m.regs[r] for r in (t.RDI, t.RSI, t.RDX))
        assert src == self.cursor and length == 288 and not self.snapshot
        self.snapshot = m.memory.bytes_at(src, length)
        m.memory.put_bytes(dst, self.snapshot)
        m.regs[t.RAX] = dst

    def visit(self, m):
        base, addr, key, cell, a, b = (m.regs[r] for r in
                                     (t.RDI, t.RSI, t.RDX, t.RCX, t.R8, t.R9))
        assert base == self.base and not self.freed
        tag = m.memory.read(cell, 8)
        self.rows.append(f"{m.memory.bytes_at(addr, 20).hex()}/{key}/{tag}/{a}/{b}")
        m.memory.put_bytes(base+56, bytes([0xdd])*32)
        m.memory.write(cell, 8, 0)

    def release(self, m):
        assert self.rows and not self.freed and m.regs[t.RDI] == self.ptr
        assert m.regs[t.RSI] == self.sizes[-1] and m.regs[t.RDX] == 0
        self.freed = True

    def run_prefix(self, start, collect, visit, n, mask):
        m = self.machine
        mem = m.memory
        mem.reset(0x10000)
        self.arena = t.NestedArena(mem)
        self.base = self.arena.allocate(88)
        self.rows, self.sizes, self.snapshot, self.freed = [], [], None, False
        wanted = (0, t.U64, 1, 1 << 63)[mask >> 2]
        keys = range(7)
        entries = []
        for i in range(1, n+1):
            if (mask ^ i) & 2:
                child = t.InnerCollection("ring", keys, capacity=8, head=6)
            else:
                node = t.Node([(k.to_bytes(20, "big"), 0) for k in keys])
                child = t.InnerCollection("tree", tree=node)
            entries.append((bytes(range(i, i+20)), child))
        if mask & 1:
            outer = t.OuterCollection("ring", entries, capacity=n+1, head=n)
        else:
            node = t.Node([(k, 0) for k, _ in entries]) if n else None
            outer = t.OuterCollection("tree", entries, node)
        self.write_words(self.base+56, self.outer_header(outer, 0))
        m.real |= frozenset([collect])
        m.calls[visit] = self.visit
        mem.statics[free] = t.MARK_BASE+free
        m.slots[t.MARK_BASE+free] = self.release
        step = m.step

        def observe(row):
            if row.va == start+0x1e2:
                raise End
            if row.va == collect:
                self.cursor = m.regs[t.RSI]
                assert mem.read(mem.read(self.cursor+72, 8), 8) == wanted
                assert [mem.read(self.cursor+x, 8) for x in (80, 184)] == [3, 3]
            return step(row)

        m.step = observe
        m.seen.clear()
        try:
            m.run(start, {t.RDI: self.base, t.RSI: wanted, t.RDX: 123, t.RCX: 456})
            raise AssertionError("premature return")
        except End:
            assert collect in m.seen and g.collectors[collect] in m.seen
            assert self.freed == bool(self.rows) == bool(self.snapshot)
        finally:
            m.step = step
        return " ".join([str(n), str(mask), *self.rows])


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
print("capstone", capstone.__version__)


def compare_body(start, collect, visit):
    data = g.raw(start, 1594)
    code = list(decoder.disasm(data, start))
    assert len(code) == 356 and sum(ins.size for ins in code) == len(data)
    print("full", hex(start), data.hex())
    shape = []
    edges = []
    for ins in code:
        if ins.mnemonic != "call":
            shape.append(bytes(ins.bytes))
            continue
        arg, = ins.operands
        if arg.type == capstone.x86.X86_OP_IMM:
            dst = arg.imm
            assert ins.bytes[0] == 0xe8 and ins.size == 5
            assert dst == 0x63f0a50 or g.image.exact_fde(dst)[0] == dst
        else:
            assert arg.mem.base == capstone.x86.X86_REG_RIP
            assert ins.bytes[:2] == b"\xff\x15" and ins.size == 6
            dst = ins.address+ins.size+arg.mem.disp
        print("edge", hex(ins.address), ins.bytes.hex(), hex(dst))
        edges.append(dst)
        shape.append(bytes(ins.bytes[:-4]))
    assert len(edges) == 13 and edges[0] == collect and edges[1] == edges[7] == visit
    assert edges[2] == edges[10] == edges[11] == free
    assert edges[4] == 0x64dfb50 and edges[8] == 0x64e5c18 and edges[12] == 0x63f0a50
    return shape, [d for j, d in enumerate(edges) if j not in (0, 1, 7)]


expected = subprocess.check_output([sys.argv[1]], text=True).splitlines()
assert len(expected) == 80
print("#115", t.SHA256)
for i, visit in enumerate((0x5a17dd0, 0x5a18550, 0x5a18190, 0x5a18840)):
    start = 0x5a164d0+i*0x640
    collect = list(g.collectors)[i%2]
    assert g.image.exact_fde(start) == (start, start+1594)
    comparison = compare_body(start, collect, visit)
    if i == 0:
        baseline = comparison
    assert comparison == baseline
    prefix = g.raw(start, 0x1e2)
    print(hex(start), hex(start+1594), prefix.hex())
    for off, dest in [(0x12c, collect), (0x1bb, visit)]:
        assert t.direct_call_target(start+off, prefix[off:off+5]) == dest
        print(hex(start+off), hex(dest), g.image.exact_fde(dest))
    rig = Caller()
    digest = hashlib.sha256()
    total = 0
    for line in expected:
        n, mask = map(int, line.split()[:2])
        actual = rig.run_prefix(start, collect, visit, n, mask)
        assert actual == line.strip(), (line, actual)
        total += len(rig.rows)
        digest.update((actual+"\n").encode())
        if n == 1 and mask in (0, 5, 10):
            print(actual)
    print(len(expected), total, digest.hexdigest())
    site = start+0x184
    assert g.raw(site, 1) == bytes([24])
    bad = Caller({site: 16}).run_prefix(start, collect, visit, 1, 0)
    assert bad != expected[16].strip()
    print("wrong key", hex(site), bad)
