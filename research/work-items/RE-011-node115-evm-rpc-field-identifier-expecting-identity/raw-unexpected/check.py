"""Static comparison and offline formatter probe. Run from repository root."""
import json, sys, struct
from pathlib import Path
folder=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(folder.parent/"raw-syntax"))
from replay import b,src,target,sha,check_output,decode,show,md,TemporaryDirectory,capstone

source=src/"raw_unexpected.rs"
def relocs(path):
    return {int(r[0],16):int(r[-1],16) for r in
            (x.split() for x in check_output(["readelf","-rW",path],text=True).splitlines())
            if len(r)==4 and r[2]=="R_X86_64_RELATIVE"}
def rip(i):
    assert i.operands[-1].mem.base==capstone.x86.X86_REG_RIP
    return i.address+i.size+i.disp
start,end=0x5c55110,0x5c55225
ref=b[start-4096:end-4096]
calls=relocs(target)
sites=decode(0x5c54bd0,0x5c54c2e)
assert calls[rip(sites[0x5c54bf8])]==start
for i in sites.values(): show(i)
ins=decode(start,end)
for i in ins.values(): show(i)
core=decode(0x5c4f380,0x5c4f641)
table=rip(core[0x5c4f387])
tags=[table+d for d in struct.unpack_from("<12i",b,table)]
print(hex(table),[hex(i) for i in tags])
assert [tags[i] for i in (0,1,2,10,11)]==[0x5c4f397,0x5c4f537,0x5c4f49f,0x5c4f607,0x5c4f40d]
assert core[0x5c4f4b9].operands[0].imm==0x5c4f551
def literal(group,a,n):
    show(group[a])
    va=rip(group[a])
    data=b[va:va+n]
    print(hex(va),data)
    return data
def pattern(group,a,n):
    data=literal(group,a,n)
    assert data[0]==n-5 and data[-4:]==b'\xc0\x01`\0'
    return lambda value:data[1:-4]+value+b'`'
boolean=pattern(core,0x5c4f3bc,14)
integer=pattern(core,0x5c4f55d,14)
floating=pattern(ins,0x5c5520b,21)
expected=[boolean(b'false'),boolean(b'true'),integer(str(2**64-1).encode()),
          integer(str(-2**63).encode()),literal(ins,0x5c55133,4),
          literal(core,0x5c4f612,8),literal(core,0x5c4f418,3)]
expected.extend(map(floating,[b'0.0',b'-0.0',b'1.0',b'-1.25',b'1.7976931348623157e+308',
    b'2.2250738585072014e-308',b'5e-324',b'inf',b'-inf',b'NaN',b'NaN']))
links={0x64dfed0:(0x5c4f380,'serde_core..de..Unexpected'),
       0x64e13d0:(0x5d0e4c0,'write_to_zmij_buffer'),
       0x64df6f0:(0x1680500,'4core3fmt5write')}
data={0x459f48:4,0x946a2c:3,0x45a0b8:4,0x946a2f:3,0x430e03:21}
def compare(path):
    blob=path.read_bytes()
    for r in check_output(["readelf","-SW",path],text=True).splitlines():
        if ' .text ' in r or ' .rodata ' in r:
            print(r)
            f=r.split()
            assert int(f[3],16)-int(f[4],16)==(4096 if '.text' in r else 0)
    symbols={int(f[0],16):f for f in (r.split() for r in check_output(["nm","-S",path],text=True).splitlines()) if len(f)==4}
    addr,=(a for a,f in symbols.items() if 'unexpected3922..Token' in f[-1])
    assert int(symbols[addr][1],16)==len(ref)
    code=blob[addr-4096:addr-4096+len(ref)]
    local=relocs(path)
    fields=[]
    for i in md.disasm(code,addr):
        show(i)
        j=ins[start+i.address-addr]
        if i.disp_size!=4 or i.operands[-1].type!=capstone.x86.X86_OP_MEM: continue
        x,y=rip(i),rip(j)
        if y in links:
            dest,name=links[y]
            assert calls[y]==dest and name in symbols[local[x]][-1]
            print('RELATIVE',hex(local[x]),hex(dest),name)
        elif y in data:
            n=data[y]
            assert blob[x:x+n]==b[y:y+n]
            print('data',b[y:y+n])
        else:
            assert y==0x5c57930 and 'Display' in symbols[x][-1] and int(symbols[x][1],16)==19
        fields.append([i.address-addr+i.disp_offset,hex(x),hex(y)])
    assert len(fields)==9
    skip={o+k for o,_,_ in fields for k in range(4)}
    diff=[i for i,(x,y) in enumerate(zip(code,ref)) if x!=y]
    assert set(diff)<=skip and 12 not in skip and code[12]==3
    changed=bytearray(code)
    changed[12]=7
    assert any(changed[i]!=ref[i] for i in range(len(code)) if i not in skip)
    return dict(target=sha(b),address=hex(start),size=len(ref),label=symbols[addr][-1],
        dependency="serde_json semantics, independently written adapter with serde_core and zmij",
        source_sha256=sha(source.read_bytes()),compiler_hex=code.hex(),offset=0,compiler_size=len(code),
        raw_equal=not diff,raw_diff_offsets=diff,rip_disp32_offset_local_target=fields,
        unmasked_equal=len(ref)-len(skip),target_body_sha256=sha(ref))
def build(tmp,thin):
    cmd=["cargo","build","-q","--offline","--locked","--release","--manifest-path",folder/"Cargo.toml","--target-dir",tmp]
    if thin: cmd+=["--config",'profile.release.lto="thin"']
    check_output(cmd)
    exe=Path(tmp)/"release/tokens"
    out=check_output([exe])
    assert out.splitlines()==expected
    print(out.decode())
    return exe
with TemporaryDirectory(dir="work") as tmp:
    exe=build(tmp,False)
    row,=(x for x in check_output(["nm","-S",exe],text=True).splitlines() if "unexpected3922..Token" in x)
    print("non-LTO",row)
    a,n=[int(x,16) for x in row.split()[:2]]
    assert n!=len(ref)
    print(exe.read_bytes()[a-4096:a-4096+n].hex())
runs=[]
for _ in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        runs.append(compare(build(tmp,True)))
assert runs[0]==runs[1]
print(json.dumps(runs[0]))
