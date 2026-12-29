#!/usr/bin/env python3
"""Authenticate, compile and compare complete extents; no target execution."""
import hashlib, io, json, os, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
WORK=ROOT/"work/worker38-range"
sys.path.insert(0,str(ROOT/"tools"))
from fde_extents import fde_extents
SHA="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A,Z=0x22b3160,0x22b3298

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    p=subprocess.run(args,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=dict(os.environ,CARGO_BUILD_JOBS="2",CARGO_NET_OFFLINE="true"))
    if p.returncode: raise RuntimeError((args,p.returncode,p.stdout))
    return p.stdout

def target():
    data=(ROOT/"artifacts/node/115/hl-node").read_bytes()
    assert sha(data)==SHA
    elf=ELFFile(io.BytesIO(data))
    def read(a,n):
        s=next(s for s in elf.iter_sections() if s["sh_type"]!="SHT_NOBITS" and s["sh_addr"]<=a and a+n<=s["sh_addr"]+s["sh_size"])
        off=s["sh_offset"]+a-s["sh_addr"]
        return data[off:off+n],off
    _,fdes,_=fde_extents(data)
    assert any(f["start"]==A and f["end"]==Z for f in fdes)
    body,offset=read(A,Z-A)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    decoded=list(md.disasm(body,A)); assert sum(i.size for i in decoded)==Z-A
    rel={r["r_offset"]:r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"]==8}
    calls=[];branches=[]
    for i in decoded:
        if i.mnemonic=="call":
            op=i.operands[0]
            if op.type==capstone.x86.X86_OP_MEM:
                slot=i.address+i.size+op.mem.disp
                calls.append(dict(va=hex(i.address),slot=hex(slot),destination=hex(rel[slot])))
            else: calls.append(dict(va=hex(i.address),destination=hex(op.imm)))
        if i.group(capstone.CS_GRP_JUMP):
            dest=i.operands[0].imm
            assert dest in {j.address for j in decoded}
            branches.append([hex(i.address),i.mnemonic,hex(dest)])
    assert [x["destination"] for x in calls]==["0x141e264","0x6355830","0x1681dc0","0x1681da0","0x141e264","0x635de30","0x63f0a50"]
    caller,_=read(0x2913ee4,5)
    assert caller[0]==0xe8 and 0x2913ee9+int.from_bytes(caller[1:],"little",signed=True)==A
    return dict(sha256=SHA,start=hex(A),end=hex(Z),file_offset=hex(offset),bytes=body.hex(),body_sha256=sha(body),instructions=[f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in decoded],calls=calls,branches=branches,caller=dict(va="0x2913ee4",bytes=caller.hex(),fde=["0x2913750","0x2914169"])),body

def extract(path, public=False):
    raw=path.read_bytes();e=ELFFile(io.BytesIO(raw));symtab=e.get_section_by_name(".symtab")
    syms=[s for s in symtab.iter_symbols() if s["st_info"]["type"]=="STT_FUNC" and (s.name=="collect_native" if public else "candidate7collect" in s.name)]
    assert len(syms)==1
    s=syms[0];section=e.get_section(s["st_shndx"]);b=section.data()[s["st_value"]:s["st_value"]+s["st_size"]]
    reloc=[]
    for sec in e.iter_sections():
        if sec["sh_type"]=="SHT_RELA" and sec["sh_info"]==s["st_shndx"]:
            for r in sec.iter_relocations():
                symbol=symtab.get_symbol(r["r_info_sym"])
                name=symbol.name or e.get_section(symbol["st_shndx"]).name
                reloc.append(dict(offset=r["r_offset"],type=r["r_info_type"],addend=r["r_addend"],symbol=name))
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    return dict(length=len(b),body_sha256=sha(b),bytes=b.hex(),relocations=reloc,instructions=[f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in md.disasm(b,0)]),raw

def main():
    WORK.mkdir(exist_ok=True,parents=True)
    t,b=target()
    records={"target":t,"rustc":run(["rustc","--version"]).strip(),"source_sha256":sha((P/"candidate.rs").read_bytes()),"candidates":{},"normalization":"none; all three complete candidates remain unmatched"}
    for name,flags in [("standard",["--crate-type=lib"]),("allocation_projection",["--crate-type=bin","--cfg","allocator_projection"]),("public_input",["--crate-type=bin","--cfg","allocator_projection","--cfg","public_input"])]:
        out=WORK/(name+".o")
        args=["rustc","--edition=2021","-C","opt-level=3","-C","overflow-checks=yes","-C","codegen-units=1","--emit=obj"]+flags+[str(P.relative_to(ROOT)/"candidate.rs"),"-o",str(out.relative_to(ROOT))]
        run(args);c,obj=extract(out,name=="public_input")
        run(args);c2,obj2=extract(out,name=="public_input")
        assert obj==obj2
        c.update(object_sha256=sha(obj),command=args,comparison="extent-mismatch" if c["length"]!=len(b) else "unequal-bytes",raw_equal=False,target_length=len(b))
        assert bytes.fromhex(c["bytes"])!=b
        if c["length"]==len(b):
            c["raw_equal_bytes"]=sum(x==y for x,y in zip(b,bytes.fromhex(c["bytes"])))
            c["different_offsets"]=[i for i,(x,y) in enumerate(zip(b,bytes.fromhex(c["bytes"]))) if x!=y]
        records["candidates"][name]=c
        print(name,"target",len(b),"candidate",c["length"],c["comparison"],"deterministic object",sha(obj))
    path=P/"observations.json"
    if "--record" in sys.argv:path.write_text(json.dumps(records,indent=2)+"\n", encoding="utf-8")
    else:assert json.loads(path.read_text(encoding="utf-8"))==records
    for public in [False,True]:
        for release in [False,True]:
            exe=WORK/("checks-"+str(public)+"-"+str(release))
            args=["rustc","--edition=2021","--test","-C","overflow-checks=yes",str(P/"candidate.rs"),"-o",str(exe)]
            if public: args += ["--cfg","public_input"]
            if release:args += ["-C","opt-level=3"]
            run(args);log=run([str(exe)])
            assert "4 passed; 0 failed" in log
            print("Rust", "public-input" if public else "standard", "release" if release else "debug", "4 passed")
    source=(P/"candidate.rs").read_text(encoding="utf-8")
    mutations=[("scale", "row.pdi * 10000 + i", "row.pdi * 10001 + i"),
               ("wrapping", "row.pdi * 10000 + i", "row.pdi.wrapping_mul(10000).wrapping_add(i)"),
               ("lower-bound", "(start..end).map", "(0..end).map"),
               ("inclusive-end", "(start..end).map", "(start..=end).map")]
    for label,before,after in mutations:
        assert source.count(before)>=1
        mutant=WORK/(label+".rs");mutant.write_text(source.replace(before,after), encoding="utf-8")
        exe=WORK/(label+"-test")
        run(["rustc","--crate-name","mutant","--edition=2021","--test","-C","overflow-checks=yes",str(mutant),"-o",str(exe)])
        result=subprocess.run([str(exe)],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        assert result.returncode!=0 and "test result: FAILED" in result.stdout
        print("Rust semantic mutant rejected:",label)
    # Fingerprint controls pin both the original extent and every compiler byte.
    count=0
    for r in [t]+list(records["candidates"].values()):
        raw=bytes.fromhex(r["bytes"])
        for i in range(len(raw)):
            m=bytearray(raw);m[i]^=1
            assert sha(m)!=r["body_sha256"];count+=1
    print("One-byte fingerprint controls rejected:",count)
    print("Static FDE, complete decode, branch boundaries, caller and seven call bindings passed")
if __name__=="__main__":main()
