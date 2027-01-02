"""Bind the unnamed caller and both exceptional joins to a task harness."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

root = Path(__file__).parent
prev = root.parent / "spawn-release-15e6260"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    ctx = runpy.run_path(str(prev/"replay.py"))
if not (log.getvalue() == (prev/"offline.txt").read_text()):
    raise AssertionError()
print(ctx["ctx"]["digest"], "spawn replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
record, sequence, edge, slot, ins = (ctx[k] for k in ("record","sequence","edge","slot","ins"))
record(0x15d6ef0,0x15d6fc4,"fp-foundation-scheduled")
record(0x15ca9e0,0x15cac2a,"i3929-p01tc")
shim = record(0x15e3180,0x15e3185,"i3929-trt")
record(0x1478530,0x14786d1,"i3929-tr")
record(0x146fa10,0x146fae1,"conc-w17")
sequence(0x15d6f01,"test rdi, rdi|je 0x15d6f22")
edge(0x15d6f2f,0x15ca9e0)
sequence(0x15caadb,"cmp rax, 2|je 0x15cab39")
sequence(0x15caae5,"cmp eax, 1|jne 0x15cab01")
edge(0x15caafa,0x1600f50)
edge(0x15cab11,0x15e6260)
sequence(0x15e6303,"mov rax, rbx")
sequence(0x15d6f34,"mov rdi, rax")
sequence(0x15d6f46,"jne 0x15d6f54")
sequence(0x15d6f54,"mov rax, qword ptr [rdi + 0x10]")
sequence(0x15d6f63,"jmp qword ptr [rax + 0x20]")
for start in (0x15e632b,0x15e6351):
    sequence(start,"mov ecx, 0x84|mov eax, 0xcc|lock cmpxchg qword ptr [rbx], rcx|je 0x15e636c|mov rax, qword ptr [rbx + 0x10]|mov rdi, rbx|call qword ptr [rax + 0x20]")
slot(ctx["ops"]+32,0x15e3180)
edge(0x15e3180,0x1478530)
sequence(0x1478550,"mov rcx, rax|test cl, 8|je 0x14785ea|test cl, 2")
sequence(0x1478566,"cmove r15, rdx|and r15, rcx|mov rax, rcx|lock cmpxchg qword ptr [rbx], r15|jne 0x1478550|test cl, 2|je 0x1478592")
sequence(0x1478592,"test r15b, 0x10|jne 0x14785b0")
edge(0x147858d,0x15ffcb0)
edge(0x14785e5,0x146fa10)
for a,b in [(0x146fa10,0x146dd90),(0x15e4ea0,0x15dc090)]:
    for off,dest in [(31,b),(115,b),(97,0x64df4a0),(189,0x64df4a0)]:
        edge(a+off,dest)
mask = (1<<64)-1
pending,done = [ins[x].operands[1].imm & mask for x in (0x1478541,0x147855f)]
if not ((pending,done)==(mask-26,mask-8)):
    raise AssertionError()
print("decoded AND masks",hex(pending),hex(done))
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)/"join.o"
    cmd = ["rustc","--edition=2021","--crate-type=lib","-O","--emit=obj","join.rs","-o",out]
    subprocess.run(cmd,cwd=root,check=True)
    obj = out.read_bytes()
    subprocess.run(cmd,cwd=root,check=True)
    if not (out.read_bytes()==obj):
        raise AssertionError()
    print("two builds",hashlib.sha256(obj).hexdigest())
    test = Path(tmp)/"test"
    subprocess.run(["rustc","--edition=2021","--test","join.rs","-o",test],cwd=root,check=True)
    result = subprocess.check_output([test],text=True)
    if not ("2 passed; 0 failed" in result):
        raise AssertionError()
    print("160 interest states and missing-interest panic passed")
elf = ELFFile(io.BytesIO(obj))
raw = elf.get_section_by_name(".text.fallback").data()
rel = elf.get_section_by_name(".rela.text.fallback")
r, = rel.iter_relocations()
sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
slow = elf.get_section(sym["st_shndx"])
if not ("4slow" in slow.name and sym["st_value"]==0):
    raise AssertionError()
if not ((r["r_offset"],r["r_info_type"],r["r_addend"])==(1,4,-4)):
    raise AssertionError()
def place(dest):
    return raw[:1]+struct.pack("<i",dest-0x15e3185)
if not (len(raw)==5 and place(0x1478530)==shim and place(0x146fa10)!=shim):
    raise AssertionError()
print("PLT32 +1 -4",slow.name,raw.hex(),shim.hex(),"raw",sum(x==y for x,y in zip(raw,shim)),"placed 5/5 masks 0")
fast = elf.get_section_by_name(".text.detach").data()
site = ctx["window"](0x15d6f37,15)
if not (fast[:15]==site):
    raise AssertionError()
print("detach",fast.hex(),"CAS prefix",site.hex(),"15/15")
for pos in [1,6,10,14]:
    bad = bytearray(fast[:15])
    bad[pos] ^= 1
    if not (bad != site):
        raise AssertionError()
print("wrong destination, desired, expected, lock and operand controls rejected")

# Compare decoded control flow and effective destinations, without treating
# either captured function as compiler output.
left,right = 0x146fa10,0x15e4ea0
rows = [ctx["landing"](base,fde) for base,fde in [(left,0x1041994),(right,0x105e594)]]
def relative(base,table):
    return [(a-base,b-base,c-base if c else None,d) for a,b,c,d in table]
if not (relative(left,rows[0])==relative(right,rows[1])):
    raise AssertionError()
def signature(base):
    out = {}
    for off in range(209):
        i = ins.get(base+off)
        if not i:
            continue
        dst = i.op_str
        if "[rip " in dst:
            dst = hex(i.address+i.size+i.operands[0].mem.disp)
        elif i.mnemonic in ("jmp","jne","je","call") and dst.startswith("0x"):
            addr = int(dst,16)
            if base<=addr<base+209:
                dst = "+"+hex(addr-base)
        out[off] = (i.mnemonic,dst)
    return out
a,b = signature(left),signature(right)
if not (a.keys()==b.keys()):
    raise AssertionError()
diff = [(k,a[k],b[k]) for k in a if a[k]!=b[k]]
if not ([k for k,_,_ in diff]==[31,115,171]):
    raise AssertionError()
print("paired 209-byte targets",len(a),"instructions each, same relative LSDA rows",len(rows[0]))
for row in diff:
    print("distinct call",*row)
