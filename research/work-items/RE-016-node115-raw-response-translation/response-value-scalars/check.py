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
for start,end in [(0x17061f0,0x170700f),(0x1707010,0x17077b2),(0x17009c0,0x1700a07)]:
    assert (start,end) in bounds
    raw = read_va(data,start,end-start)
    print("indexed FDE",hex(start),hex(end),hashlib.sha256(raw).hexdigest())
    for i in md.disasm(raw,start):
        ins[i.address] = i
        if any(a <= i.address < b for a,b in [
            (0x17061f0,0x1706293),(0x17063d8,0x17065f0),(0x17068b7,0x17068ff),
            (0x1706975,0x17069af),(0x1706aef,0x1706b31),(0x1706d0a,0x1706d96),
            (0x17072d2,0x17072ec),(0x17009c0,0x17009ee)]):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    assert i.address+i.size == end

def imm(site):
    return ins[site].operands[-1].imm

for site,dest in [(0x17072d2,0x17061f0),(0x1706401,0x1700040),(0x1706447,0x1700040),
                  (0x1706986,0x17009c0),(0x17009d6,0x5c56920),(0x1706d82,0x16ffc80)]:
    assert ins[site].mnemonic == "call" and imm(site) == dest
rela = next(s for s in sections if s["name"] == ".rela.dyn")
bindings = {s:d for s,k,d in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"]+rela["size"]]) if k == 8}
call = ins[0x17068d8]
slot = call.address+call.size+call.disp
assert call.mnemonic == "call" and slot == 0x64e08f8 and bindings[slot] == 0x5c56b60
assert bindings.get(slot+8) != bindings[slot] and bindings[0x64e4ce0] == 0x5c572b0
print("scanner RELATIVE",hex(slot),hex(bindings[slot]),"shift rejected, distinct UTF8 scanner")
for name in ["json-string-scanner"]:
    result = sp.check_output(["python3","-B",f"research/work-items/RE-014-node115-{name}/verify.py"],text=True)
    print(result[:280].rstrip())
lea = ins[0x1706282]
base = lea.address + lea.size + lea.disp
count = imm(0x1706278)+1
raw = read_va(data,base,4*count)
print("relative dispatch",hex(base),raw.hex())
table = {i-ins[0x1706274].disp:base+x for i,(x,) in enumerate(struct.iter_unpack("<i",raw))}
assert set(table.values()) == {0x170642c,0x1706293,0x17065f0,0x1706461,0x17064fc,0x1706575}
assert ins[0x17064f2].op_str == "eax, eax" and ins[0x17063ff].op_str == "edx, edx"
literals = {
    0x1706461: ([0x1706485,0x17064a4,0x17064c4,0x17064e4],"0 {} 0"),
    0x17064fc: ([0x1706520,0x170653f,0x170655f],str(imm(0x170656d))+" {}"),
    0x1706575: ([0x1706599,0x17065b8,0x17065d8],"0 {} "+str(imm(0x17065e6))),
}
err = imm(0x170698f)
assert err == imm(0x17072df) == imm(0x17068f6)
mask = imm(0x1706226)
ws = bytes(x for x in range(imm(0x1706235)+1) if mask >> x & 1)
quote, minus = imm(0x17063d8),imm(0x17063e1)
cases = []
def add(buf,want):
    cases.append((f"2 2c3a{buf.hex()}\n",want))

for pad in (b"",ws,b" "*65+b"\n"):
    n = 2+len(pad)
    eof = lambda at: f"{err} {at} {imm(0x1706975)}"
    assert imm(0x1706259)==imm(0x1706975)
    add(pad,eof(n))
    for x in range(256):
        lead = pad+bytes([x])
        dest = table.get(x)
        if dest in literals:
            sites,fmt = literals[dest]
            suffix = bytes(map(imm,sites))
            for j,expected in enumerate(suffix):
                add(lead+suffix[:j],eof(n+1+j))
                for y in range(256):
                    buf = lead+suffix[:j]+bytes([y])+suffix[j+1:]+b"!"
                    want = fmt.format(n+1+len(suffix)) if y==expected else f"{err} {n+2+j} {imm(0x1706d5c)}"
                    add(buf,want)
            continue
        if x in ws:
            want = eof(n+1)
        elif dest in (0x1706293,0x17065f0):
            want = f"container {n}"
        elif x == quote:
            lead += b'x"'
            want = f"{imm(0x1706af4)} {n+3} 78"
        elif x == minus:
            want = f"number {n+1} 0"
        elif (x+imm(0x170642c))%256 < imm(0x1706430):
            want = f"number {n} {imm(0x1706442)}"
        else:
            want = f"{err} {n} {imm(0x1706d71)}"
        add(lead,want)
for x in range(256):
    if x>=32 and x not in (quote,92):
        add(bytes([quote,x,quote]),f"{imm(0x1706af4)} 5 {x:02x}")
    add(('"\\u%04x"'%x).encode(),f"{imm(0x1706b04)} 10 {chr(x).encode().hex()}")
build = "work/rpc-value"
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
for old,new in [(" 9"," 5"),("13 ","12 "),("18 ","0 ")]:
    def selected(y):
        return y.startswith("22 ") and y.endswith(old) if old==" 9" else y.startswith(old)
    errors = sum(y.replace(old,new,1)!=z for (_,y),z in zip(cases,got) if selected(y))
    assert errors
    print("mutant",old,new,"detected",errors)
