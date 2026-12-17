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
for start,end in [(0x1700bd0,0x1700d8d),(0x1707010,0x17077b2),(0x17053a0,0x1705503)]:
    assert (start,end) in bounds
    raw = read_va(data,start,end-start)
    print("indexed FDE",hex(start),hex(end),hashlib.sha256(raw).hexdigest())
    for i in md.disasm(raw,start):
        ins[i.address] = i
        if any(a <= i.address < b for a,b in [
            (0x1700be9,0x1700c24),(0x1707010,0x170710f),(0x1707143,0x17072d7),
            (0x1707356,0x1707372),(0x1707651,0x1707696),(0x17053a0,0x1705503)]):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    assert i.address+i.size == end
for site,dest in [(0x1700c1f,0x1707010),(0x170715b,0x17053a0),(0x17072d2,0x17061f0),
                  (0x1707088,0x16ffc80),(0x170540a,0x16ffc80),(0x170736d,0x16ffc80),
                  (0x1707668,0x16ffc80),(0x1707681,0x17006b0)]:
    assert ins[site].mnemonic == "call" and ins[site].operands[0].imm == dest
rela = next(s for s in sections if s["name"] == ".rela.dyn")
bindings = {s:d for s,k,d in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"]+rela["size"]]) if k == 8}
call = ins[0x17071a8]
slot = call.address+call.size+call.disp
assert call.mnemonic == "call" and slot == 0x64e08f8 and bindings[slot] == 0x5c56b60
assert bindings.get(slot+8) != bindings[slot] and bindings[0x64e4ce0] == 0x5c572b0
print("scanner RELATIVE",hex(slot),hex(bindings[slot]),"shift rejected, distinct UTF8 scanner")
for name in ["json-string-scanner","json-error-position"]:
    result = sp.check_output(["python3","-B",f"research/work-items/RE-014-node115-{name}/verify.py"],text=True)
    print(result[:280].rstrip())

def imm(site):
    return ins[site].operands[-1].imm

assert imm(0x1700c15) == 0x8000 and imm(0x17070d2) == 1
mask = imm(0x1707048)
assert mask == imm(0x17053c2)
ws = bytes(x for x in range(imm(0x1707057)+1) if mask >> x & 1)
assert ws == b"\t\n\r "
brace, end, quote, comma, colon = map(imm,[0x1707092,0x1705420,0x1705439,0x170544a,0x17072b0])
assert quote == imm(0x17054a5) and end == imm(0x17054bc)
borrow, own = imm(0x1707210), imm(0x170721a)
cases = []
def add(mode, buf, expected):
    cases.append((f"{mode} {buf.hex()}\n",expected))

def error(site, buf, at):
    prefix = buf[:at+1]
    line = prefix.count(b"\n")+1
    col = len(prefix.split(b"\n")[-1])
    return f"Syntax {{ code: {imm(site)}, cursor: {at}, line: {line}, column: {col} }}"

# Independently enumerate each successor, with EOF and every candidate byte.
for pad in (b"",ws,b"\n\r\n"+b" "*65):
    for mode,lead,stage,eof in [
            ("first",b"",0,0x1707077),("first",b"{",1,0x17053f6),
            (6,b'{"x":1',2,0x17053f6),(6,b'{"x":1,',3,0x1705497),
            ("first",b'{"x"',4,0x1707356)]:
        prefix = lead+pad
        n = len(prefix)
        add(mode,prefix,error(eof,prefix,n))
        for b in range(256):
            buf = prefix+bytes([b])
            if b in ws:
                want = error(eof,buf,n+1)
            elif stage == 0:
                want = error(0x17053f6,buf,n+1) if b == brace else f"BeforeTypeError {{ cursor: {n} }}"
            elif stage == 4:
                want = f"{borrow} {n+1} 78" if b == colon else error(0x1707651,buf,n)
            elif b == end:
                want = error(0x17054c2,buf,n) if stage == 3 else f"End {{ cursor: {n} }}"
            elif stage == 2:
                want = error(0x1705497,buf,n+1) if b == comma else error(0x17054d5,buf,n)
            elif b == quote:
                buf += b'x": '
                want = f"{borrow} {n+4} 78"
            else:
                want = error(0x170543f if stage == 1 else 0x17054e3,buf,n)
            add(mode,buf,want)
for b in range(32,256):
    if b not in (34,92):
        buf = b'{"'+bytes([b])+b'":'
        add("first",buf,f"{borrow} 5 {b:02x}")
for u in range(256):
    buf = ('{"\\u%04x":'%u).encode()
    add("first",buf,f"{own} 10 {chr(u).encode().hex()}")
build = "work/rpc-member"
for cmd in [["rustc","-V"],["cargo","build","--offline","--locked","--manifest-path",
            "src/node115-raw-response-translation/Cargo.toml","--target-dir",build],
            ["rustc","--edition=2024",str(Path(__file__).with_name("probe.rs").relative_to(Path.cwd())),"--extern",
             f"node115_raw_response_translation={build}/debug/libnode115_raw_response_translation.rlib",
             "-L",f"dependency={build}/debug/deps","-o",build+"/probe"]]:
    print(*cmd)
    print(sp.check_output(cmd,text=True).strip())
got = sp.check_output([build+"/probe"],input="".join(x for x,_ in cases),text=True).splitlines()
assert len(got) == len(cases)
diff = [(x,y,z) for (x,y),z in zip(cases,got) if y != z]
print("cases",len(got),"mismatches",len(diff),diff[:2])
assert not diff
for old,new in [("code: 21,","code: 17,"),("code: 8,","code: 3,"),("13 ","12 ")]:
    errors = sum(y.replace(old,new,1)!=z for (_,y),z in zip(cases,got) if old!="13 " or y.startswith(old))
    assert errors
    print("mutant",old,new,"detected",errors)
