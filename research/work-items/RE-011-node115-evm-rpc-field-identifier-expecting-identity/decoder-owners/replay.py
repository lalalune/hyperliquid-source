"""Static field and enclosing visitor associations, Linux node 115."""
import hashlib
import platform
import struct
from pathlib import Path
from subprocess import check_output
import capstone as cs

assert __debug__
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
sha = lambda x: hashlib.sha256(x).hexdigest()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115", sha(data), platform.python_version(), cs.__version__)
print(check_output(["readelf", "--version"], text=True).splitlines()[0])
for row in check_output(["readelf", "-SW", target], text=True).splitlines():
    f = row.split()
    if len(f) > 5 and f[1] in (".text", ".rodata", ".data.rel.ro"):
        print(row)
        assert int(f[3], 16) - int(f[4], 16) == {
            ".text":4096, ".rodata":0, ".data.rel.ro":8192}[f[1]]
frames = check_output(["readelf", "-wf", target], text=True).splitlines()
rel = {}
for row in check_output(["readelf", "-rW", target], text=True).splitlines():
    f = row.split()
    if len(f) == 4 and f[2] == "R_X86_64_RELATIVE":
        rel[int(f[0],16)] = int(f[3],16)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

def body(a, end):
    row, = (r for r in frames if f"pc={a:016x}..{end:016x}" in r)
    raw = data[a-4096:end-4096]
    print(row, sha(raw))
    ins = list(md.disasm(raw,a))
    assert sum(i.size for i in ins) == len(raw)
    return ins

def dest(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address+i.size+i.disp

def show(seq):
    for i in seq:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

def table(v, method, label):
    header = data[v-8192:v-8192+24]
    assert struct.unpack("<3Q",header) == (0,0,1)
    assert rel[v+24] == method
    print(hex(v), header.hex(), "RELATIVE", hex(v+24),hex(method))
    ins = body(method,method+25)
    show(ins)
    a = dest(ins[3])
    assert ins[4].operands[-1].imm == len(label)
    raw = data[a:a+len(label)]
    assert raw == label
    print(hex(a),raw.hex(),raw)

def check_edge(seq, v, callee):
    assert seq[0].mnemonic == "lea" and seq[0].op_str.startswith("rdx,")
    assert dest(seq[0]) == v
    assert all(i.mnemonic in ("lea","mov") and "rdx" not in i.op_str for i in seq[1:-1])
    call = seq[-1]
    assert call.mnemonic == "call"
    if call.operands[0].type == cs.CS_OP_IMM:
        assert call.operands[0].imm == callee
    else:
        assert rel[dest(call)] == callee

def reject(fn,*args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise ValueError("control accepted")

for start,end,field,outer,writer,label,keys in [
    (0x16fdba0,0x16fdf82,0x640bcf0,0x640e8c8,0x174c750,b"struct variant JsonRpcResult::Success",[(0x47e529,b"result")]),
    (0x16fdf90,0x16fe4d2,0x640bd10,0x640e8e8,0x174c6f0,b"struct variant JsonRpcResult::Error",[(0x47e524,b"error")]),
    (0x16fe920,0x16ff3b2,0x640bd30,0x640bcd0,0x174c710,b"struct JsonRpcError",[(0x459e80,b"code"),(0x47e4d1,b"message"),(0x45a158,b"data")]),
]:
    ins = body(start,end)
    for v,m,name in [(field,0x174c730,b"field identifier"),(outer,writer,label)]:
        k, = [k for k,i in enumerate(ins) if i.mnemonic=="lea" and i.disp and i.operands[-1].mem.base==cs.x86.X86_REG_RIP and dest(i)==v]
        n = next(j for j in range(k,k+6) if ins[j].mnemonic=="call")
        seq = ins[k:n+1]
        show(seq)
        helper = 0x5c54bd0 if v in (0x640e8c8,0x640e8e8) else 0x1704de0
        check_edge(seq,v,helper)
        reject(check_edge,seq,v+32,helper)
        reject(check_edge,seq,v,helper+1)
        reject(table,v,m+1,name)
        table(v,m,name)
    for addr,key in keys:
        assert data[addr:addr+len(key)] == key
        refs = [k for k,i in enumerate(ins) if i.mnemonic=="lea" and i.disp and i.operands[-1].mem.base==cs.x86.X86_REG_RIP and dest(i)==addr]
        assert len(refs)==(1 if key==b"data" else 2)
        print(hex(addr),key)
        for k in refs:
            show(ins[k:k+3])
            assert ins[k+2].mnemonic=="mov" and ins[k+2].operands[-1].imm==len(key)
    if start==0x16fdf90:
        show([i for i in ins if 0x16fe0a1<=i.address<=0x16fe0cf])
        assert any(i.address==0x16fe0cf and i.mnemonic=="call" and i.operands[0].imm==0x16fe920 for i in ins)
print("RELATIVE 0x64e0900",hex(rel[0x64e0900]))
print("3 paired decoders, 6 call sites, 18 rejected wrong-table/helper/slot expectations")
