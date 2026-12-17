"""Offline RE-011 forwarded response checks. Run from the repository root."""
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
for start,end in [(0x173edc0,0x173f53f),(0x5d0e4c0,0x5d0e871)]:
    assert (start,end) in bounds
    print("indexed FDE",hex(start),hex(end))
    for i in md.disasm(read_va(data,start,end-start),start):
        ins[i.address] = i
        if any(a <= i.address < b for a,b in [
            (0x173f1cb,0x173f232),(0x173f354,0x173f366),(0x173f503,0x173f525),
            (0x5d0e647,0x5d0e651),(0x5d0e7be,0x5d0e7ca)]):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)

def slot(site):
    i = ins[site]
    assert i.bytes[:2] == b"\xff\x15"
    return i.address + i.size + i.disp

rela = next(s for s in sections if s["name"] == ".rela.dyn")
bindings = {s:d for s,k,d in struct.iter_unpack("<QQq",data[rela["offset"]:rela["offset"]+rela["size"]]) if k == 8}
assert bindings[slot(0x173f1fb)] == 0x5d0e4c0
assert bindings.get(slot(0x173f1fb)+8) != 0x5d0e4c0
copy = slot(0x173f357)
record, = [r for r in sp.check_output(["readelf","-rW",target],text=True).splitlines()
           if r.startswith(f"{copy:016x} ")]
print(record)
assert "R_X86_64_GLOB_DAT" in record and "memcpy@GLIBC_2.14" in record
assert ins[0x173f520].op_str == "0x173f223"
assert ins[0x173f360].op_str == "qword ptr [rbx + 0x10], r15"
for name in ["RE-016-node115-raw-response-translation","RE-011-node115-fee-history-ratio-json"]:
    result = sp.check_output(["python3","-B",f"research/work-items/{name}/verify.py"],text=True)
    print(name, result.strip()[-200:])

base = ins[0x5d0e4fd]
table = base.address + base.size + base.disp + 0x870
window = read_va(data,0x5d0e647,10)
def spelling(e, bias):
    if (e+bias) % 2**32 < window[7]:
        return "0."+"0"*(-1-e)+"1" if e < 0 else "1"+"0"*e+".0"
    row = read_va(data,table+8*(e+324),8)
    return "1"+row[:int.from_bytes(row[6:],"little")].decode()

# Decimal powers with a one-digit shortest significand, both signs.
cases = [(sign+"1e"+str(e),sign+spelling(e,window[4]))
         for e in range(-323,309) for sign in ("","-")]
assert sum(spelling(e,window[4]+1)!=spelling(e,window[4]) for e in range(-323,309)) == 2
cases += [("0","0.0"),("-0","-0.0"),("5e-324","5e-324"),("NaN","null"),("inf","null"),("-inf","null")]
crate = "node115-raw-response-translation"
for cmd in [["rustc","-V"],["readelf","--version"],
            ["cargo","build","--locked","--offline","--manifest-path",f"src/{crate}/Cargo.toml","--target-dir","work/float-build"],
            ["rustc","--edition=2024",str(Path(__file__).with_name("probe.rs")),"--extern",
             "node115_raw_response_translation=work/float-build/debug/libnode115_raw_response_translation.rlib",
             "-L","dependency=work/float-build/debug/deps","-o","work/float-build/probe"]]:
    print(*cmd)
    print(sp.check_output(cmd,text=True).split("\n")[0])
got = sp.check_output(["work/float-build/probe"],input="".join(x+"\n" for x,_ in cases),text=True).splitlines()
assert len(got) == len(cases)
diff = []
for (x,s),out in zip(cases,got):
    expected = '{"fee":['+s+',false]}'
    if out != expected:
        diff.append((x,expected,out))
    if x in ["1e-6","1e-5","1e15","1e16","-0","5e-324","inf"]:
        print(x,expected,out)
print("cases",len(cases),"mismatches",len(diff),diff[:3])
assert not diff
