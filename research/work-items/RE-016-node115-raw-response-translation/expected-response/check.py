"""RE-011 #3922. ELF readers adapted from sibling exponent-diagnostics."""
import hashlib
from pathlib import Path
import struct
import subprocess as sp
import sys
import capstone
sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115", digest, sys.version.split()[0], capstone.__version__)
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
index = {(r["start"],r["fde"]) for r in header}
bounds = {(r["start"],r["end"]) for r in records if (r["start"],r["fde"]) in index}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
def inspect(starts, ranges):
    for start in starts:
        end, = [b for a,b in bounds if a==start]
        raw=read_va(data,start,end-start)
        print("indexed FDE",hex(start),hex(end),hashlib.sha256(raw).hexdigest())
        for i in md.disasm(raw,start):
            ins[i.address]=i
            if any(a<=i.address<b for a,b in ranges):
                print(hex(i.address),i.bytes.hex(),i.mnemonic,*([i.op_str] if i.op_str else []))
        assert i.address+i.size==end

def relocation(site):
    i=ins[site]
    slot=site+i.size+i.disp
    line, = [line for line in relocs if line.startswith(f"{slot:016x} ")]
    print(line)
    assert line.split()[2]=="R_X86_64_RELATIVE"
    return int(line.split()[-1],16)

relocs=sp.check_output(["readelf","-rW",target],text=True).splitlines()
print(sp.check_output(["readelf","--version"],text=True).splitlines()[0])
inspect([0x1707010,0x17006b0,0x5c54bd0,0x5c57950,0x174c770],
        [(0x1707672,0x1707688),(0x17008c0,0x17008d5),(0x1700936,0x170093f),
         (0x5c54bd0,0x5c54c2e),(0x5c57950,0x5c57960),(0x174c770,0x174c789)])
def rip(pc):
    i=ins[pc]
    return pc+i.size+i.disp

assert ins[0x1707681].operands[0].imm==0x17006b0
assert relocation(0x17008ca)==0x5c54bd0
assert rip(0x5c54c0c)==0x5c57950
assert ins[0x5c54c24].operands[0].imm==0x5c54e00
fmt=b"\x0einvalid type: \xc0\x0b, expected \xc0\x00"
assert read_va(data,rip(0x5c54c18),len(fmt))==fmt
print(hex(rip(0x5c54c18)),fmt.hex(),repr(fmt))
slot=rip(0x1707672)+ins[0x5c57957].disp
line,=[l for l in relocs if l.startswith(f"{slot:016x} ")]
print(line)
assert line.split()[2]=="R_X86_64_RELATIVE" and int(line.split()[-1],16)==0x174c770

def linked(blob,addr,size):
    # Only file-backed PT_LOAD bytes participate in the linked probe.
    start,=struct.unpack_from("<Q",blob,32)
    width,count=struct.unpack_from("<HH",blob,54)
    segments=[struct.unpack_from("<IIQQQQ",blob,start+i*width) for i in range(count)]
    offset,=[off+addr-va for kind,_,off,va,_,n in segments
             if kind==1 and va<=addr and addr+size<=va+n]
    return blob[offset:offset+size]

def compare(path):
    blob=Path(path).read_bytes()
    symbols=sp.check_output(["nm","-SC",path],text=True).splitlines()
    for name,va in [("Expected",0x5c57950),("ExpectedResponse",0x174c770)]:
        if name=="Expected":
            raw=Path(sys.argv[1]).read_bytes()
            pc,n=0,len(raw)
            sym="Expected::fmt standalone object section"
        else:
            sym,=[s for s in symbols if "expected::"+name+" as core::fmt::Display" in s]
            pc,n=[int(x,16) for x in sym.split()[:2]]
        print(sym)
        end,=[b for a,b in bounds if a==va]
        original=read_va(data,va,end-va)
        compiled=raw if name=="Expected" else linked(blob,pc,n)
        print("target",original.hex(),"rust",compiled.hex())
        assert n==len(original)
        fixed=bytearray(compiled)
        if name=="ExpectedResponse":
            lea,=[i for i in md.disasm(compiled,pc) if i.mnemonic=="lea"]
            assert lea.address-pc==11 and lea.disp_size==4
            ref=lea.address+lea.size+lea.disp
            count=ins[0x174c782].operands[1].imm
            target_ref=rip(0x174c77b)
            literal=read_va(data,target_ref,count)
            print("literal",hex(target_ref),hex(ref),literal.hex(),literal)
            assert literal==linked(blob,ref,count)==b"struct JsonRpcResponse"
            offset=lea.address-pc+lea.disp_offset
            struct.pack_into("<i",fixed,offset,target_ref-(va+11+lea.size))
            assert linked(blob,ref+1,count)!=literal
            assert compiled!=original
        assert fixed==original
        print("raw",sum(a==b for a,b in zip(original,compiled)),"resolved",n,"of",n)
        for k in range(n):
            fixed[k]^=1
            assert fixed!=original
            fixed[k]^=1
        print(n,"single-byte changes rejected")
for path in sys.argv[2:]:
    compare(path)
