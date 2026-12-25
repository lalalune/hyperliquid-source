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
for path in paths:
    for va in path:
        start, end = image.exact_fde(va)
        assert start == va
        body = blob[image.offset(start):image.offset(start)+end-start]
        print(hex(start), hex(end), hashlib.sha256(body).hexdigest())
        for ins in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, start):
            if va == path[0] and ins.address < start+0x310:
                continue
            if va == path[2] and 0x148 <= ins.address-start < 0xaba:
                continue
            print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, *ins.op_str.splitlines())


callers = [(0x2c4efa0, paths[0]), (0x55bbaf0, paths[1]), (0x55bc580, paths[1])]
helper = 0x4485840
assert image.relative()[0x64e7ca0] == helper
for va in [helper] + [c for c, _ in callers]:
    start, end = image.exact_fde(va)
    assert start == va
    body = blob[image.offset(start):image.offset(start)+end-start]
    print(hex(start), hex(end), hashlib.sha256(body).hexdigest())
    if va != helper:
        body = body[0x2bd:0x3a5]
        start += 0x2bd
    for ins in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, start):
        print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, *ins.op_str.splitlines())


def model(caller, path, rank, tag, patches=None):
    m = x.Machine(image, patches)
    m.real = set(path)
    m.memory.statics[slot] = slot
    m.real.add(helper)
    m.memory.statics[0x64e7ca0] = helper
    stack = x.STACK_TOP-0x500
    table = stack+0xf0
    book = x.HEAP_BASE
    root = book+0x5000
    leaves = [root+i*512 for i in (1, 2, 3)]
    selected = leaves[rank//11]
    moves = []

    def move(cpu):
        dst, src, size = [cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX)]
        assert all(selected <= p <= selected+280-size for p in (dst, src))
        moves.append((dst-selected, src-selected, size))
        cpu.memory.put_bytes(dst, cpu.memory.bytes_at(src, size))
        cpu.regs[x.RAX] = dst

    m.slots[slot] = move
    put, read = m.memory.write, m.memory.read
    for i, v in enumerate([1 << 63, root, 1, 32]):
        put(table+8*i, 8, v)

    def node(addr, keys):
        put(addr+274, 2, len(keys))
        for j, k in enumerate(keys):
            put(addr+184+8*j, 8, 2*k)
            put(addr+16*j, 8, int(k%3 != 0))
            put(addr+16*j+8, 8, 2000000+k)

    node(root, [11, 22])
    put(root+176, 8, 0)
    for j, leaf in enumerate(leaves):
        put(root+280+j*8, 8, leaf)
        put(leaf+176, 8, root)
        put(leaf+272, 2, j)
        node(leaf, range(11*j+1, 11*j+11))
    key = 2*rank+1
    for off, v in [(0xf0, 1<<63), (0xf8, 0), (0x108, 0), (0x150, book+0x200), (0x158, 140)]:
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
        pc = m.step(x.decode(m.read_code, pc))
    else:
        raise ValueError("step limit")
    assert visited == [helper]*tag + list(path)
    assert m.regs[x.RSP] == stack
    assert m.regs[x.RAX] == 2
    assert [read(table+8*i, 8) for i in range(4)] == [1 << 63, root, 1, 33]
    assert read(root+274, 2) == 2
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
        assert count == 10 + (leaf == selected)
        for i in range(count):
            emit(leaf, i)
        if j < 2:
            emit(root, j)
    return " ".join(rows), moves

packet = Path(__file__).resolve().parent
crate = Path("src/node115-risk-oracle-scaled-value")
for i in range(2):
    out = Path("work/i3916/leaf")/str(i)
    sp.run(["cargo","build","--release","--offline","--locked","--lib","--manifest-path",crate/"Cargo.toml","--target-dir",out],check=True)
    lib = out/"release/libnode115_risk_oracle_scaled_value.rlib"
    sp.run(["rustc","--edition=2021","-O",packet/"probe.rs","--extern",f"node115_risk_oracle_scaled_value={lib}","-o",out/"probe"],check=True)
    got = sp.check_output([out/"probe"],text=True).splitlines()
    current = hashlib.sha256(lib.read_bytes()).hexdigest(),got
    if i:
        assert current == first
    first = current
    print("archive",i,current[0])
assert len(got) == 66
for caller, path in callers:
    for case, line in enumerate(got):
        rank, tag = divmod(case, 2)
        assert line.startswith(f"{rank} {tag} ")
        rust = line.split(" ", 2)[2]
        actual, moves = model(caller, path, rank, tag)
        i = rank % 11
        expected = [(192+8*i, 184+8*i, 8*(10-i)), (16*i+16, 16*i, 16*(10-i))]
        assert moves == (expected if i < 10 else [])
        print(hex(caller), hex(path[0]), rank, tag, moves,
              *[hashlib.sha256(s.encode()).hexdigest() for s in (actual, rust)])
        assert actual == rust
    # JBE -> JB loses the last pair on a penultimate insertion.
    branch = path[2]+0x45
    assert blob[image.offset(branch)] == 0x76
    good, moves = model(caller, path, 9, 1)
    bad, skipped = model(caller, path, 9, 1, {branch: 0x72})
    assert bad != good and not skipped
    print(hex(branch), moves, skipped, good, bad)
