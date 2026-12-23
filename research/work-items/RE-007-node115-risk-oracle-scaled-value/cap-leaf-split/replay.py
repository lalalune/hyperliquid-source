"""Static #115 risk cap tree leaf inserts. Run from root."""
import hashlib
import subprocess as sp
import sys
from pathlib import Path

import capstone
sys.path.insert(0, 'tools')
import x86_115 as x

binary = Path("artifacts/node/115/hl-node")
blob = binary.read_bytes()
digest = hashlib.sha256(blob).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-007 #3916",digest,capstone.__version__,sys.version.split()[0],sp.getoutput("rustc -V"))
image = x.Image(blob)
slot = 0x64df568
line, = [l for l in sp.check_output(["readelf","-rW",binary],text=True).splitlines()
         if l.startswith(f"{slot:016x} ")]
assert "R_X86_64_GLOB_DAT" in line and "memmove@" in line
print(line)
paths = [(0x2dbefa0, 0x26d55d0, 0x1c8a150),
         (0x4dd3d10, 0x51f4750, 0x4c3bce0)]
callers = [(0x2c4efa0, paths[0]), (0x55bbaf0, paths[1]), (0x55bc580, paths[1])]
helper = 0x4485840
alloc, copy = 0x64df480, 0x64df508
assert image.relative()[0x64e7ca0] == helper and image.relative()[alloc] == 0x6355830
for line in sp.check_output(["readelf","-rW",binary],text=True).splitlines():
    if line.startswith(f"{copy:016x} "):
        assert "memcpy@" in line
        print(line)
        break
else:
    raise ValueError("memcpy")
seen = set()


def record():
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for va in sorted({helper, *(c for c, _ in callers), *paths[0], *paths[1]}):
        start, end = image.exact_fde(va)
        assert start == va
        body = blob[image.offset(start):image.offset(start)+end-start]
        print(hex(start), hex(end), hashlib.sha256(body).hexdigest())
        for ins in decoder.disasm(body, start):
            if ins.address in seen:
                print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, *ins.op_str.splitlines())
                seen.remove(ins.address)
    assert not seen


def model(caller, path, rank, tag, width, patches=None, inspect=None):
    m = x.Machine(image, patches)
    m.real = {*path, helper}
    m.memory.statics.update({slot:slot, copy:copy, alloc:0x6355830, 0x64e7ca0:helper})
    stack = x.STACK_TOP-0x500
    table = stack+0xf0
    book = x.HEAP_BASE
    root = book+0x9000
    leaves = [root+i*512 for i in range(1, width+1)]
    child, local = divmod(rank, 12)
    sizes = {root:376, **dict.fromkeys(leaves,280)}
    allocations, moves = [], []

    def reserve(cpu):
        size = cpu.regs[x.RDI]
        assert size in (280,376)
        addr = root+512*(len(sizes))
        sizes[addr] = size
        allocations.append(addr)
        cpu.regs[x.RAX] = addr

    def move(cpu, overlap):
        dst, src, size = [cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX)]
        assert overlap or abs(dst-src) >= size
        for p in (dst, src):
            assert any(a <= p <= a+n-size for a,n in sizes.items())
        moves.append((dst-root, src-root, size))
        cpu.memory.put_bytes(dst, cpu.memory.bytes_at(src, size))
        cpu.regs[x.RAX] = dst

    m.slots[slot] = lambda cpu: move(cpu, True)
    m.slots[copy] = lambda cpu: move(cpu, False)
    m.slots[0x6355830] = reserve
    put, read = m.memory.write, m.memory.read
    for i, v in enumerate([1 << 63, root, 1, width*12-1]):
        put(table+8*i, 8, v)

    def node(addr, keys):
        put(addr+274, 2, len(keys))
        for j, k in enumerate(keys):
            put(addr+184+8*j, 8, 2*k)
            put(addr+16*j, 8, int(k%3 != 0))
            put(addr+16*j+8, 8, 2000000+k)

    node(root, range(12, width*12, 12))
    put(root+176, 8, 0)
    for j, leaf in enumerate(leaves):
        put(root+280+j*8, 8, leaf)
        put(leaf+176, 8, root)
        put(leaf+272, 2, j)
        node(leaf, range(12*j+1, 12*j+12))
    key = 2*rank+1
    for off, v in [(0xf0, 1<<63), (0xf8, 0), (0x108, 0), (0x150, book+0x200), (0x158, 300)]:
        put(book+off, 8, v)
    put(book+0x200+key*96+32, 8, 1)
    m.regs[x.RSP], m.regs[x.R12], m.regs[x.R15] = stack, book, key
    m.regs[x.R14], m.regs[x.RBP] = tag, 1000000
    pc = caller+0x2bd
    visited = []
    for _ in range(2000):
        if pc == caller+0x3a5:
            break
        if pc in m.real:
            visited.append(pc)
        if pc == path[0]:
            assert tuple(m.regs[i] for i in (x.RDI, x.RSI, x.RDX, x.RCX)) == (table, key, tag, 1000000)
        if not patches: seen.add(pc)
        pc = m.step(x.decode(m.read_code, pc))
    else:
        raise ValueError("step limit")
    assert visited == [helper]*tag + list(path)
    assert m.regs[x.RSP] == stack
    assert m.regs[x.RAX] == 2
    if inspect:
        return inspect(read,table,root,leaves,allocations,sizes,moves,child,local)
    assert [sizes[a] for a in allocations] == [280]
    assert [read(table+8*i, 8) for i in range(4)] == [1 << 63, root, 1, width*12]
    leaves.insert(child+1,allocations[0])
    assert read(root+274,2) == width and read(root+176,8) == 0
    rows = []
    def emit(addr, i):
        k = read(addr+184+8*i, 8)
        present = read(addr+16*i, 8)
        assert present in (0, 1)
        rows.append(f"{k}:{read(addr+16*i+8, 8) if present else 0}")

    for j, leaf in enumerate(leaves):
        assert read(root+280+j*8, 8) == leaf
        assert read(leaf+176, 8) == root and read(leaf+272, 2) == j
        count = read(leaf+274, 2)
        left = 5 if local < 5 or local == 6 else 6
        assert count == {child:left, child+1:11-left}.get(j,11), (rank,j,count)
        for i in range(count):
            emit(leaf,i)
        if j < width:
            emit(root,j)
    pivot = read(root+184+8*child,8)
    assert pivot == 24*child + (10 if local < 5 else 12 if local <= 6 else 14), pivot
    return " ".join(rows), pivot, moves


def build(packet, width):
    crate = Path("src/node115-risk-oracle-scaled-value")
    for i in range(2):
        out = Path("work/i3916/split")/str(i)
        sp.run(["cargo","build","--release","--offline","--locked","--lib","--manifest-path",crate/"Cargo.toml","--target-dir",out],check=True)
        lib = out/"release/libnode115_risk_oracle_scaled_value.rlib"
        sp.run(["rustc","--edition=2021","-O",packet/"probe.rs","--extern",f"node115_risk_oracle_scaled_value={lib}","-o",out/"probe"],check=True)
        got = sp.check_output([out/"probe",str(width*12-1)],text=True).splitlines()
        current = hashlib.sha256(lib.read_bytes()).hexdigest(),got
        if i:
            assert current == first
        first = current
        print("archive",i,current[0])
    assert len(got) == width*24
    return got


if __name__ == "__main__":
    got = build(Path(__file__).resolve().parent, 3)
    for caller, path in callers:
        for case, line in enumerate(got):
            rank, tag = divmod(case, 2)
            assert line.startswith(f"{rank} {tag} ")
            rust = line.split(" ", 2)[2]
            actual, pivot, moves = model(caller,path,rank,tag,3)
            print(hex(caller),rank,tag,pivot,moves,
                  *[hashlib.sha256(s.encode()).hexdigest() for s in (actual,rust)])
            assert actual == rust
        branch = path[2]+0x56
        assert blob[image.offset(branch)] == 5
        try:
            model(caller,path,5,1,3,{branch:6})
        except AssertionError as err:
            assert err.args == ((5, 0, 5),)
            print("pivot control",hex(branch),5,6,err)
        else:
            raise AssertionError("undetected pivot change")
    record()
