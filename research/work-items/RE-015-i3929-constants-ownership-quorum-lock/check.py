#!/usr/bin/env python3
"""Static, digest-bound data/caller proof; never executes the captured ELF."""
import bisect
import hashlib
import io
import json
import math
from pathlib import Path
import platform
import struct
import sys
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents
PACKET = Path(__file__).parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    sections = list(elf.iter_sections())
    def read(a, n):
        for s in sections:
            if s["sh_type"] != "SHT_NOBITS" and s["sh_addr"] <= a and a+n <= s["sh_addr"]+s["sh_size"]:
                off = s["sh_offset"] + a-s["sh_addr"]
                return data[off:off+n]
        raise AssertionError((hex(a), n))
    def fileoff(a):
        return next(s["sh_offset"]+a-s["sh_addr"] for s in sections if s["sh_addr"] <= a < s["sh_addr"]+s["sh_size"] and s["sh_type"] != "SHT_NOBITS")
    rel = {r["r_offset"]: (r["r_info_type"], r["r_addend"]) for s in sections if s["sh_type"] == "SHT_RELA" for r in s.iter_relocations()}
    for a, b in [(0x64e0918,0x64f06c0),(0x64f06c0,0x17785f0),(0x64df9f0,0x5c87d50),(0x64e7348,0x4fb98f0)]:
        assert rel[a] == (8,b), (hex(a),rel[a])
    _, fdes, _ = fde_extents(data)
    fs = {r["start"]:r for r in fdes}
    md = Cs(CS_ARCH_X86,CS_MODE_64); md.detail = True
    decoded = {}
    bodies = []
    for a,b in [(0x4fb98f0,0x4fba20d),(0x4fbd920,0x4fbde1f)]:
        assert fs[a]["end"] == b
        raw=read(a,b-a); ins=list(md.disasm(raw,a))
        assert sum(x.size for x in ins)==len(raw)
        decoded.update({x.address:x for x in ins})
        bodies.append(dict(start=hex(a),end=hex(b),file_offset=hex(fileoff(a)),fde=hex(fs[a]["fde"]),lsda=hex(fs[a]["lsda"]),sha256=hashlib.sha256(raw).hexdigest()))
    def exact(a,m,o):
        i=decoded[a]; assert (i.mnemonic,i.op_str)==(m,o),(hex(a),i.mnemonic,i.op_str)
    def rip(a,target):
        i=decoded[a]; refs=[i.address+i.size+o.mem.disp for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
        assert refs == [target],(hex(a),refs)
    for a,m,o in [
        (0x4fb9901,"mov","r12, qword ptr [rdi]"),(0x4fb9904,"lea","rdi, [r12 + 0x10]"),
        (0x4fb9918,"mov","qword ptr [rsp + 0x160], 0x18"),
        (0x4fb9949,"je","0x4fb99a1"),(0x4fb99a1,"lea","rsi, [rsp + 0x150]"),
        (0x4fb99a9,"call","0x4fbd920"),(0x4fba100,"call","0x4fbd920"),
        (0x4fbdcee,"ucomisd","xmm0, qword ptr [rip - 0x4b646ee]"),
        (0x4fbdcf6,"jbe","0x4fbdd2a"),
        (0x4fbdcff,"mov","eax, dword ptr [rbx + 0x50]"),
        (0x4fbdd02,"test","eax, eax"),(0x4fbdd04,"jne","0x4fbdd4d"),
        (0x4fbdd06,"movzx","eax, byte ptr [rbx + 0x48]"),
        (0x4fbdd0a,"cmp","rax, 0x20"),(0x4fbdd0e,"ja","0x4fbdd2a"),
        (0x4fbdd10,"movabs","rcx, 0x10078c000"),(0x4fbdd1a,"bt","rcx, rax"),
        (0x4fbdd1e,"jae","0x4fbdd2a"),(0x4fbdd26,"test","eax, eax"),
        (0x4fbdd28,"jne","0x4fbdd82"),(0x4fbdd2a,"mov","eax, r13d"),
        (0x4fbdd56,"lea","rdi, [rbx + 0x50]"),
        (0x4fbdd76,"movzx","eax, byte ptr [rbx + 0x48]"),
        (0x4fbdd7a,"cmp","rax, 0x20"),(0x4fbdd7e,"jbe","0x4fbdd10"),
        (0x4fbdd80,"jmp","0x4fbdd2a"),(0x4fbddb5,"jmp","0x4fbdd2a")]: exact(a,m,o)
    for a,t in [(0x4fb9909,0x919b54),(0x4fbdcee,0x459608),(0x4fbdcf8,0x64e0918),
                (0x4fbdd20,0x64f01d8),(0x4fbdd5a,0x6411220),(0x4fbdd61,0x6411248),
                (0x4fbdd70,0x64df9f0),(0x4fbdd82,0x64f01c0),(0x4fbdd92,0x64f01d8),
                (0x4fbdd99,0x63fe250),(0x4fbdda0,0x63fe278),(0x4fbddaf,0x64df9f0)]: rip(a,t)
    assert read(0x919b54,24)==b"ClientBlock::hash_quorum"
    threshold=struct.unpack("<d",read(0x459608,8))[0]; assert threshold==3.0
    # Independently follow each selected AwsName descriptor, rather than assume enum order from source.
    selected=[i for i in range(256) if i<=32 and (0x10078c000>>i)&1]
    expected={14:"HeavyTestnet",15:"HeavyMainnet",19:"SoloTestnet",20:"SoloMainnet",21:"LockerTestnet",22:"LockerMainnet",32:"SoloSandbox"}
    assert selected==list(expected)
    names={}
    for i in selected:
        slot=0x6410ce8+16*i; kind,p=rel[slot]; assert kind==8
        n=struct.unpack("<Q",read(slot+8,8))[0]
        names[i]=read(p,n).decode(); assert names[i]==expected[i]
    # Complete E8/E9 candidate scan of .text, then confirm boundaries from the containing FDE.
    text=elf.get_section_by_name(".text"); buf=text.data(); base=text["sh_addr"]
    starts=[r["start"] for r in fdes]; callers=[]
    for op in (b"\xe8",b"\xe9"):
        pos=-1
        while True:
            pos=buf.find(op,pos+1)
            if pos<0 or pos+5>len(buf): break
            a=base+pos
            if a+5+struct.unpack_from("<i",buf,pos+1)[0]!=0x4fbd920: continue
            owner=fdes[bisect.bisect_right(starts,a)-1]
            if not a<owner["end"]: continue
            ii=list(md.disasm(read(owner["start"],owner["end"]-owner["start"]),owner["start"]))
            if any(i.address==a and i.mnemonic in ("call","jmp") for i in ii): callers.append([hex(owner["start"]),hex(a)])
    assert callers==[["0x4fb98f0","0x4fb99a9"],["0x4fb98f0","0x4fba100"]],callers
    assert not [s for s,r in rel.items() if r==(8,0x4fbd920)]
    # Algebraic truth table of the proven compare/bit-test, not execution of the ELF.
    boundaries=[-math.inf,0.0,math.nextafter(3.0,-math.inf),3.0,math.nextafter(3.0,math.inf),math.inf,math.nan]
    cases=0
    for x in boundaries:
        for tag in range(256):
            for once in (0,1,3):
                decoded_gate=(not math.isnan(x) and x>threshold) and tag<=32 and bool((0x10078c000>>(tag&63))&1) and once!=0
                model_gate=(x>3.0 and tag in expected and once!=0)
                assert decoded_gate==model_gate
                cases+=1
    ranges=[(0x4fb9901,0x4fb994b),(0x4fb99a1,0x4fb99ae),(0x4fba0f5,0x4fba105),(0x4fbdce4,0x4fbdd3f),(0x4fbdd4d,0x4fbddba)]
    raw=[dict(va=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in decoded.values() if any(a<=i.address<b for a,b in ranges)]
    return dict(target_sha256=DIGEST,functions=bodies,callers=callers,relative_address_taken=[],names=names,threshold=threshold,algebraic_cases=cases,instructions=raw)

def main():
    data=(ROOT/"artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest()==DIGEST
    out=inspect(data)
    elf=ELFFile(io.BytesIO(data))
    def off(a):
        return next(s["sh_offset"]+a-s["sh_addr"] for s in elf.iter_sections() if s["sh_type"]!="SHT_NOBITS" and s["sh_addr"]<=a<s["sh_addr"]+s["sh_size"])
    controls=[]
    # Bypass whole-file digest only here, to exercise the semantic evidence checks themselves.
    for name,a in [("threshold",0x459608+7),("cell_displacement",0x4fbdcf8+3),("aws_field",0x4fbdd06+3),("mask",0x4fbdd10+2),("upper_bound",0x4fbdd0a+3),("fast_branch",0x4fbdd0e+1),("slow_branch",0x4fbdd7e+1),("consumer_call",0x4fb99a9+1),("once_address",0x4fbdd92+3),("name_length",0x6410ce8+14*16+8)]:
        damaged=bytearray(data); damaged[off(a)]^=1
        try: inspect(bytes(damaged))
        except (AssertionError,KeyError,UnicodeDecodeError): controls.append(name)
        else: raise AssertionError("mutation accepted: "+name)
    out["rejected_mutations"]=controls
    rendered=json.dumps(out,indent=2,sort_keys=True)+"\n"
    if "--write" in sys.argv: (PACKET/"observations.json").write_text(rendered, encoding="utf-8")
    else: assert (PACKET/"observations.json").read_text(encoding="utf-8")==rendered
    print("Python",platform.python_version(),"Capstone",capstone.__version__)
    print("PASS: 2 FDEs; 2 direct caller edges; 7 named tags;",out["algebraic_cases"],"algebraic boundary cases;",len(controls),"rejected corruptions; no target execution")
if __name__=="__main__": main()
