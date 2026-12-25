"""Static #115 risk cap ring inserts. Run from root."""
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
paths = [(0x2dbefa0,0x24c5160,0x24b9d30,0x24dd3f0),
         (0x4dd3d10,0x57f7830,0x57eccc0,0x5816130)]
for path in paths:
    for va in path:
        a,b = image.exact_fde(va)
        assert a == va
        body = blob[image.offset(a):image.offset(a)+b-a]
        print(hex(a),hex(b),hashlib.sha256(body).hexdigest())
        if va in path:
            for i in capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64).disasm(body,a):
                if va in path[:2] and i.mnemonic != "call":
                    continue
                print(hex(i.address),i.bytes.hex(),i.mnemonic,*i.op_str.splitlines())

def model(path,n,head,at,tag,patch=None):
    m = x.Machine(image,patch)
    m.real = set(path)
    m.memory.statics[slot] = slot
    table = x.HEAP_BASE
    base = table+256
    moves = []
    def move(cpu):
        dst,src,size = [cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX)]
        assert all(base <= p <= base+70*24-size for p in (dst,src))
        moves.append((dst-base,src-base,size))
        cpu.memory.put_bytes(dst,cpu.memory.bytes_at(src,size))
        cpu.regs[x.RAX] = dst
    m.slots[slot] = move
    def write(addr,*words):
        for i,w in enumerate(words):
            m.memory.write(addr+i*8,8,w)
    write(table,70,base,head,n)
    for i in range(n):
        write(base+(head+i)%70*24,2*i+2,1,2000001+i)
    m.run(path[0],{x.RDI:table,x.RSI:2*at+1,x.RDX:tag,x.RCX:1000000})
    assert m.regs[x.RAX] == 2
    read = lambda addr: m.memory.read(addr,8)
    pos,count = read(table+16),read(table+24)
    assert read(table)==70 and read(table+8)==base and count==n+1
    result = [str(pos),str(count)]
    for j in range(count):
        addr = base+(pos+j)%70*24
        assert read(addr+8) in (0,1)
        result.append(f"{read(addr)}:{read(addr+16) if read(addr+8) else 0}")
    return " ".join(result),moves

packet = Path(__file__).resolve().parent
crate = Path("src/node115-risk-oracle-scaled-value")
for i in range(2):
    out = Path("work/i3916/moves")/str(i)
    sp.run(["cargo","build","--release","--offline","--locked","--lib","--manifest-path",crate/"Cargo.toml","--target-dir",out],check=True)
    lib = out/"release/libnode115_risk_oracle_scaled_value.rlib"
    sp.run(["rustc","--edition=2021","-O",packet/"probe.rs","--extern",f"node115_risk_oracle_scaled_value={lib}","-o",out/"probe"],check=True)
    got = sp.check_output([out/"probe"],text=True).splitlines()
    current = hashlib.sha256(lib.read_bytes()).hexdigest(),got
    if i:
        assert current == first
    first = current
    print("archive",i,current[0])
assert len(set(got)) == 120
for path in paths:
    for line in got:
        *args,rust = line.split(" ",4)
        actual,moves = model(path,*map(int,args))
        print(hex(path[0]),*args,moves,*[hashlib.sha256(s.encode()).hexdigest() for s in (actual,rust)])
        assert actual == rust,(actual,rust)

# Relocate the actual library member at each target VA, without masking.
for tool in ("readelf", "objdump", "ar", "objcopy"):
    print(sp.check_output([tool, "--version"], text=True).splitlines()[0])
member, = [s for s in sp.check_output(["ar", "t", lib], text=True).splitlines()
           if s.endswith(".o")]
obj = out / "member.o"
obj.write_bytes(sp.check_output(["ar", "p", lib, member]))
blocks = sp.check_output(["objdump", "-r", obj], text=True).split("RELOCATION RECORDS FOR [")
block, = [b for b in blocks if "wrap_copy" in b.splitlines()[0]]
section = block.split("]")[0]
print(block.strip())
offsets = []
for record in block.strip().splitlines()[2:]:
    off, kind, symbol = record.split()
    assert kind == "R_X86_64_GOTPCREL" and symbol == "memmove-0x0000000000000004"
    offsets.append(int(off, 16))
assert len(set(offsets)) == len(offsets) == 9
raw = out / "wrap"
sp.run(["objcopy", "--dump-section", f"{section}={raw}", obj, out/"copy.o"], check=True)
source = raw.read_bytes()
print("source", hashlib.sha256(source).hexdigest(), source.hex())

for path in paths:
    start, end = image.exact_fde(path[-1])
    target = blob[image.offset(start):image.offset(start)+end-start]
    assert len(source) == len(target) == 725

    def relocate(got_slot):
        result = bytearray(source)
        for off in offsets:
            assert source[off:off+4] == bytes(4)
            displacement = got_slot - (start + off + 4)
            result[off:off+4] = displacement.to_bytes(4, "little", signed=True)
        return result

    assert relocate(slot) == target
    assert relocate(slot+8) != target
    print(hex(start), "raw", sum(a == b for a,b in zip(source,target)),
          "relocated", len(target), "wrong slot rejected")
    # JAE -> JA changes the side chosen at equal distances.
    branch = path[2] + 0x40
    assert blob[image.offset(branch)] == 0x73
    good, moves = model(path, 10, 69, 5, 1)
    bad, other = model(path, 10, 69, 5, 1, {branch: 0x77})
    assert good.split()[1:] == bad.split()[1:]
    assert (good.split()[0], bad.split()[0]) == ("68", "69")
    print(hex(branch), "tie head 68 -> 69", moves, other)
