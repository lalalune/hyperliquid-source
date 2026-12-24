"""Static #115 role selector vs info-api. Run from repository root."""
import hashlib, platform, subprocess, sys
from pathlib import Path
import capstone
sys.path.insert(0, "tools")
import x86_115 as x

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
build = Path("work/mi24fresh")
sha = lambda b: hashlib.sha256(b).hexdigest()
blob = x.BINARY.read_bytes()
assert sha(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = x.Image(blob)
print("RE-012 #3921 Linux x86-64 #115", sha(blob), platform.python_version(), capstone.__version__)
print("python3 -B",packet.relative_to(Path.cwd()) / "replay.py")
print(subprocess.check_output(["rustc","+1.95.0","-V"],text=True).strip())
for path in ("src/info-api/src/user_role.rs","src/info-api/Cargo.lock","tools/x86_115.py"):
    print(path,sha(Path(path).read_bytes()))
lookup = 0x2b7cdb0
cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
for va,sites in [(0x2a55500,[0x2a55634,0x2a557c6]),(lookup,None),
                 (0x4716b00,[0x4716b0b,0x4716b26,0x4716b36,0x4716ba3]),
                 (0x24cd450,[0x24cd45b,0x24cd465,0x24cd4da,0x24cd61b])]:
    _, end = image.exact_fde(va)
    data = blob[image.offset(va):image.offset(va)+end-va]
    print("FDE",hex(va),hex(end),sha(data))
    code = {i.address:i for i in cs.disasm(data,va)}
    for at in sites or code:
        i = code[at]
        print(f"{at:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        if va == 0x2a55500:
            assert i.mnemonic == "call" and int(i.op_str,16) == lookup
slot = 0x64dfb50
assert (slot,6,0,12) in image.relocations()
assert b"memcmp@" in next(l for l in subprocess.check_output(["readelf","-Wr",x.BINARY]).splitlines() if l.startswith(b"00000000064dfb50 "))
def compare(cpu):
    left,right,n = (cpu.regs[r] for r in (x.RDI,x.RSI,x.RDX))
    assert n == 20
    a,b = [cpu.memory.bytes_at(ptr,n) for ptr in (left,right)]
    cpu.regs[x.RAX] = ((a>b)-(a<b)) & 0xffffffff

def oracle(mask,flip,patch=None):
    cpu = x.Machine(image,patch)
    cpu.real = {0x4716b00,0x24cd450}
    mem = cpu.memory
    mem.statics[slot] = slot
    cpu.slots[slot] = compare
    base = x.HEAP_BASE
    key,out = base+0x6000,base+0x6100
    query = bytes(range(20))
    mem.put_bytes(key,query)
    mem.put_bytes(out,b"\xcc"*21)
    for n,offset in enumerate([0x46f0,0x1588,0x4810,0x14d8]):
        row = bytearray(query)
        if not mask & (1<<n):
            if flip == 21:
                continue
            if flip < 20:
                row[flip] ^= 128
        table,ptr = base+offset,base+0x9000+0x100*n
        mem.write(table+8,8,ptr)
        if n == 1:
            mem.write(table,8,1)
            mem.write(table+24,8,1)
            mem.put_bytes(ptr,bytes(row))
        else:
            mem.write(table+16,8,1)
            mem.put_bytes(ptr+(72 if n==3 else 8),bytes(row))
            if n != 3:
                mem.put_bytes(ptr+28,bytes(range(240,220,-1) if n==0 else range(99,119)))
    assert cpu.run(lookup,{x.RDI:out,x.RSI:base,x.RDX:key}) == out
    visited = "".join(str(n+1) for n,pc in enumerate([0x2b7cddf,0x2b7ce25,0x2b7cf32,0x2b7cfde]) if pc in cpu.seen)
    result = mem.bytes_at(out,21)
    if result[0] in (0,1,3):
        assert result[1:] == b"\xcc"*20
        result = result[:1]
    return f"{mask} {flip} {visited} {result.hex()}"

expected = [oracle(m,f) for m in range(16) for f in range(22)]
for line in expected:
    print(line)
for release in [False,True]:
    profile = "release" if release else "debug"
    subprocess.run(["cargo","+1.95.0","build","--offline","--locked","--manifest-path","src/info-api/Cargo.toml","--target-dir",build]+(["--release"] if release else []),check=True)
    folder = build/profile
    subprocess.run(["rustc","+1.95.0","--edition=2021",packet/"probe.rs","-L",f"dependency={folder}/deps","--extern",f"info_api={folder}/libinfo_api.rlib","-o",folder/"probe"]+(["-O"] if release else []),check=True)
    actual = subprocess.check_output([folder/"probe"],text=True).splitlines()
    assert len(actual)==len(expected)
    for a,b in zip(actual,expected):
        assert a==b,(a,b)
    print(profile,len(actual),"exact selector results and reached indexes",sha("\n".join(actual).encode()))
for m,at in [(15,0x2b7cdeb),(6,0x2b7cf09),(4,0x2b7cfd0),(8,0x2b7d013)]:
    bad = oracle(m,21,{at:blob[image.offset(at)]^1})
    assert bad != expected[m*22+21]
    print("detected",hex(at),bad)
