"""RE-011 #3922. FDE and RELATIVE readers adapted from sibling response-exponents."""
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
                print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        assert i.address+i.size==end

def relocation(site):
    i=ins[site]
    slot=site+i.size+i.disp
    line, = [line for line in relocs if line.startswith(f"{slot:016x} ")]
    print(line)
    assert line.split()[2]=="R_X86_64_RELATIVE"
    return int(line.split()[-1],16)

relocs=sp.check_output(["readelf","-rW",target],text=True).splitlines()
inspect([0x1700420,0x5c515f0,0x17009c0,0x5c52670,0x1704680,0x5c537a0,0x5c54800,0x5c56920],[])
print(sp.check_output(["readelf","--version"],text=True).splitlines()[0])
def operand(pc):
    i=ins[pc]
    return pc+i.size+i.disp

def check(change=None):
    def same(site,actual,expected):
        if site==change:
            actual ^= 1
        assert actual==expected, hex(site)
    for start,helper,loc,drop in [
        (0x1700420,0x17009c0,(0x640bdc8,0x640c070),0x1704680),
        (0x5c515f0,0x5c52670,(0x64c20a8,0x64c20d8),0x5c537a0)]:
        for offset,code in [(0x1ec,5),(0x215,14),(0x257,13)]:
            pc=start+offset
            same(pc,ins[pc].operands[-1].imm,code)
        assert ins[start+0x25f].operands[0].imm==start+0x1f4
        for offset in [0x1fd,0x226]:
            pc=start+offset
            assert ins[pc].mnemonic=="call"
            same(pc,ins[pc].operands[0].imm,helper)
        for offset,index,ref,n,line,col,suffix,panic in [
            (0x261,0,0x443bc0,58,611,19,b"serde_json/src/de.rs",0x1681dc0),
            (0x26e,0,0x443bc0,58,611,19,b"serde_json/src/de.rs",0x1681da0),
            (0x27b,1,0x4365e0,60,570,9,b"serde_json/src/read.rs",0x1681da0)]:
            pc=start+offset
            assert ins[pc].mnemonic=="lea"
            same(pc,operand(pc),loc[index])
            buf=read_va(data,loc[index],24)
            same(loc[index],int.from_bytes(buf,"little"),n<<64|line<<128|col<<160)
            path=read_va(data,ref,n)
            assert path.endswith(suffix)
            if change is None:
                assert relocation(pc)==ref and relocation(pc+7)==panic
                print(hex(loc[index]),buf.hex(),suffix.decode(),hashlib.sha256(path).hexdigest())
        for offset,dest in [(22,0x5c56920),(40,0x64e0b08),(52,drop),(60,0x63f0a50),(65,0x64df4c0)]:
            pc=helper+offset
            i=ins[pc]
            value=operand(pc) if i.disp else i.operands[0].imm
            same(pc,value,dest)
        if change is None:
            assert relocation(helper+40)==0x5c54800
            assert relocation(helper+65)==0x1680cab
        # Only the non-owning tags emitted above are reachable on these edges.
        test,exit_pc=(0x1704683,0x17046ab) if drop==0x1704680 else (0x5c537ab,0x5c5383f)
        assert ins[test-3].op_str=="rax, qword ptr [rdi]"
        assert ins[test].op_str=="rax, rax" and ins[test+3].mnemonic=="je"
        assert ins[test+5].mnemonic=="cmp" and ins[test+5].op_str=="eax, 1"
        assert ins[test+8].mnemonic=="jne"
        same(test+8,ins[test+8].operands[0].imm,exit_pc)
        path=[]
        while True:
            step=ins[exit_pc]
            path.append(step.mnemonic)
            if step.mnemonic=="ret":
                break
            exit_pc+=step.size
        assert path in (["ret"],["add"]+["pop"]*4+["ret"])
        for pc,i in sorted(ins.items()):
            if start+0x1ec<=pc<start+648 or helper<=pc<helper+71 or drop<=pc<drop+(44 if drop==0x1704680 else 242):
                if change is None:
                    print(hex(pc),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    left,right=[read_va(data,p,71) for p in (0x17009c0,0x5c52670)]
    fields={i for pos in (23,42,53,61,67) for i in range(pos,pos+4)}
    assert all(a==b for i,(a,b) in enumerate(zip(left,right)) if i not in fields)
    if change is None:
        print("target pair raw",sum(a==b for a,b in zip(left,right)),"/71, nonoperand 51/51")
check()
controls=[0x170060c,0x1700635,0x1700677,0x170061d,0x5c51816,0x1700681,0x5c5186b,
          0x640bdc8,0x64c20d8,0x17009d6,0x5c52698,0x17009f4,0x5c526ac,0x1700a01,0x170468b,0x5c537b3]
for pc in controls:
    try:
        check(pc)
    except AssertionError as e:
        assert str(e)==hex(pc)
    else:
        raise AssertionError(hex(pc))
print("rejected one-bit operand/record changes",len(controls))
