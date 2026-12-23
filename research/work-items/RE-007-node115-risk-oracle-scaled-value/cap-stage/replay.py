"""Static cap dispatch through replacement or first structural operation."""
import sys
import hashlib
import subprocess as sp
from pathlib import Path

import capstone
sys.path.insert(0, "tools")
import x86_115 as x

blob = Path("artifacts/node/115/hl-node").read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-007 #3916", sha(blob), capstone.__version__, sys.version.split()[0], sp.getoutput("rustc -V"))
image = x.Image(blob)
paths = [(0x2c4efa0, 0x2dbefa0, 0x24c5160),
         (0x55bbaf0, 0x4dd3d10, 0x57f7830),
         (0x55bc580, 0x4dd3d10, 0x57f7830)]
helper = 0x4485840
assert image.relative()[0x64e7ca0] == helper
for va in sorted({helper, *(v for path in paths for v in path)}):
    a,b = image.exact_fde(va)
    assert a == va
    body = blob[a-4096:b-4096]
    print(hex(a), hex(b), sha(body))
    if va in (p[0] for p in paths):
        assert len(body) == 2691
        body, a = body[0x2bd:0x3a5], a+0x2bd
    for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body,a):
        print(hex(i.address),i.bytes.hex(),i.mnemonic, *i.op_str.splitlines())

def opt(v):
    return "None" if v is None else f"Some({v})"

def model(path, large, n, key, cap, patch=None, shift=0):
    start, insert, search = path
    m = x.Machine(image, patch)
    m.real = {helper, insert, search}
    m.memory.statics[0x64e7ca0] = helper
    put, get = m.memory.write, m.memory.read
    book, stack = x.HEAP_BASE, x.STACK_TOP-0x500
    table, base = stack+0xf0, book+0x5000
    for off,v in [(0xf0,1<<63),(0xf8,0),(0x108,0),(0x150,book+0x200),(0x158,140)]:
        put(book+off,8,v)
    put(book+0x200+key*96+32,8,1)
    for j,v in enumerate([1<<63,base,1,n] if large else [70,base,59,n]):
        put(table+8*j,8,v)
    cells = {}
    def node(addr, indices):
        put(addr+274,2,len(indices))
        for j,k in enumerate(indices):
            put(addr+184+j*8,8,2*k)
            cells[2*k] = addr+shift+j*16
    if large:
        node(base,[11,22])
        for j,indices in enumerate([range(1,11), range(12,22), range(23,n+1)]):
            child = base+(j+1)*512
            put(base+280+8*j,8,child)
            node(child,indices)
    else:
        for i in range(n):
            addr = base+24*((59+i)%70)
            put(addr,8,2*i+2)
            cells[2*i+2] = addr+8
    for k,addr in cells.items():
        put(addr,8,int(k!=22))
        put(addr+8,8,2000000+k//2)
    m.regs[x.RSP],m.regs[x.R12],m.regs[x.R15] = stack, book, key
    m.regs[x.R14],m.regs[x.RBP] = int(cap is not None),cap or 777
    pc = start+0x2bd
    stops = {0xc9:"demote",0x1de:"promote",0x272:"ring-new",0x3d9:"tree-new"}
    for _ in range(2000):
        if pc == start+0x974:
            route, old = "reject", "Err(TooLow)"
            break
        if pc == start+0x3a5:
            route = "replace"
            tag,value = m.regs[x.RAX],m.regs[x.RDX]
            assert tag in (0,1)
            old = f"Ok(Some({opt(value if tag else None)}))"
            break
        if pc-insert in stops:
            route = stops[pc-insert]
            old = None
            break
        if pc == insert:
            assert tuple(m.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX)) == (table,key,int(cap is not None),cap or 777)
        pc = m.step(x.decode(m.read_code,pc))
    else:
        raise ValueError("step limit")
    kind = "tree" if large else "ring"
    rows = {k:get(a+8,8) if get(a,8) else None for k,a in cells.items()}
    # Beyond structural calls use the ordered-map contract, not modeled bytes.
    if old is None:
        old = f"Ok({('Some('+opt(rows[key])+')') if key in rows else 'None'})"
        kind = "tree" if route in ("promote","tree-new") else "ring"
        rows[key] = cap
    result = f"{kind} {old} ["+", ".join(f"({k}, {opt(v)})" for k,v in sorted(rows.items()))+"]"
    return route,result

packet = Path(__file__).resolve().parent
crate = Path("src/node115-risk-oracle-scaled-value")
tmp = Path("work/i3916/stage")
for i in range(2):
    out = tmp/str(i)
    sp.run(["cargo","build","--release","--offline","--locked","--lib","--manifest-path",crate/"Cargo.toml","--target-dir",out],check=True)
    lib = out/"release/libnode115_risk_oracle_scaled_value.rlib"
    sp.run(["rustc","--edition=2021","-O",packet/"probe.rs","--extern",f"node115_risk_oracle_scaled_value={lib}","-o",out/"probe"],check=True)
    got = sp.check_output([out/"probe"],text=True).splitlines()
    current = sha(lib.read_bytes()),got
    if i:
        assert current == first
    first = current
    print("archive",i,current[0])
cases = [(l,n,k,c) for l,n in [(False,63),(False,64),(True,31),(True,32)]
         for k in (2,22,44,n*2,25) for c in (None,999999,1000000)]
for path in paths:
    for case,rust in zip(cases,got,strict=True):
        route,expected = model(path,*case)
        print(hex(path[0]),*case,route,*[sha(s.encode()) for s in (expected,rust)])
        assert expected == rust,(expected[:90],rust[:90])
    for case,delta,value in [((False,64,25,None),0x19b,65), ((True,32,2,None),0x3b,33)]:
        normal = model(path,*case)
        changed = model(path,*case,{path[1]+delta:value})
        assert normal[0] != changed[0] and normal[1] != changed[1]
        print("threshold",hex(path[1]+delta),value,normal[0],changed[0])
    wrong = model(path,True,32,2,None,shift=8)[1]
    assert wrong != got[45]
    print("shifted value rejected",wrong[:55],got[45][:55])
