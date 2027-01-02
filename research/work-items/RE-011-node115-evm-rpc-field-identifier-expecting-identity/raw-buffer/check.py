"""Check the outer buffered conversion separately from the inner reader."""
import json
import struct
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import check_output
sys.dont_write_bytecode = True
folder = Path(__file__).resolve().parent
sys.path.insert(0,str(folder.parent/"raw-syntax"))
from replay import b, decode, show, src, target, sha, md

def run(*args, cwd=None):
    return check_output(args,text=True,cwd=cwd)

for tool in ("cargo","ar","objdump","objcopy","nm"):
    print(run(tool,"--version").splitlines()[0])
for path in [src/"raw_buffer.rs",src/"raw_type.rs",src/"data_map.rs",src/"raw_custom.rs",folder/"probe.rs",
             folder/"Cargo.toml",folder/"Cargo.lock"]:
    print(path.name,sha(path.read_bytes()))
start,end = 0x1742270,0x1742403
ins = {}
for a,z in [(0x16b5100,0x16b56e3),(start,end),(0x5c54e90,0x5c55104),(0x5c53f00,0x5c54718)]:
    for addr,i in decode(a,z).items():
        ins[addr]=i
        if a==start or 0x16b51fb<=addr<=0x16b5226 or addr in (0x16b5135,0x5c542ae,0x5c542cb):
            show(i)

def imm(addr):
    return ins[addr].operands[-1].imm

def rip(addr):
    i=ins[addr]
    return addr+i.size+i.disp

assert imm(0x16b5135) & ((1<<64)-1)==0x8000000000000005
assert imm(0x16b5205)==0x1700d90 and imm(0x16b521a)==start
assert ins[0x16b521f].disp==8
def routes(raw):
    cmp,branch=md.disasm(raw,0x16b520a)
    return (cmp.op_str=="qword ptr [rsp + 0x48], rbp" and branch.mnemonic=="jne"
            and branch.operands[0].imm==0x16b54e9)
guard=ins[0x16b520a].bytes+ins[0x16b520f].bytes
assert routes(guard)
for index in (4,6,7):
    bad=bytearray(guard)
    bad[index]^=1
    assert not routes(bad)
    print("rejected",bad.hex())

assert ins[0x17422b4].disp==24 and imm(0x17422b9)==0x174230f
assert ins[0x17422bf].disp==32 and imm(0x1742371)==40
assert imm(0x5c542ae)==0 and imm(0x5c542cb)==40
rels=run("readelf","-rW",target).splitlines()
for addr,dest in [(0x17422c8,0x5c54e90),(0x1742317,0x5c54e90),(0x17422d9,0x1689420),
                  (0x1742307,0x1680500),(0x174233a,0x5c53f00),(0x1742360,0x635de30),
                  (0x174237b,0x635de30)]:
    row,=(r for r in rels if r.startswith(f"{rip(addr):016x} "))
    print(hex(addr),row)
    assert "RELATIVE" in row and int(row.split()[-1],16)==dest

fmt=rip(0x17422f6)
pattern=b[fmt:fmt+23]
print(hex(fmt),pattern.hex())
assert pattern==b"\xc0\x09 at line \xc0\x08 column \xc0\0"
table=rip(0x5c54e93)
def expected(tag,line,col):
    entry=table+struct.unpack_from("<i",b,table+4*tag)[0]
    va=rip(entry+11)
    size=imm(entry+18)
    msg=b[va:va+size]
    print(tag,hex(entry),hex(va),msg)
    return (msg+pattern[2:11]+str(line).encode()+pattern[13:21]+str(col).encode()).decode()
samples=[expected(5,1,3),expected(10,3,3),expected(22,1,5)]

def build(tmp):
    run("cargo","build","-q","--locked","--offline","--release","--manifest-path",
        folder/"Cargo.toml","--target-dir",tmp)
    output=run(tmp/"release/buffer")
    print(output)
    lines=output.splitlines()
    assert len(lines)==4 and lines[3]=="syntax-to-data 1024 data-to-data 3264"
    for got,want in zip(lines,samples):
        assert got.endswith(" "+want) and not got.endswith(" "+want[:-1]+"!")
    run("ar","x","release/libbuffer3922.rlib",cwd=tmp)
    obj,=(o for o in sorted(tmp.glob("*.o")) if "14buffered_error" in run("nm","--defined-only",o))
    off,size,_,sym=next(r.split() for r in run("nm","-S",obj).splitlines() if "14buffered_error" in r)
    run("objcopy","--dump-section",f".text.{sym}={tmp/'part'}",obj,tmp/"copy")
    raw=(tmp/"part").read_bytes()
    assert int(off,16)==0 and int(size,16)==len(raw)
    print(sym,run("objdump","-drw",obj).split("<"+sym+">:\n")[1].split("\n\n")[0],sep="\n")
    ref=b[start-4096:end-4096]
    assert len(raw)!=len(ref)
    return dict(start=start,end=end,target=sha(b),target_body_sha256=sha(ref),
                source_offset=0,source_body_sha256=sha(raw),compiler_size=len(raw),
                target_size=len(ref),comparison="extent-mismatch",source="compiler.hex"),raw.hex()

runs=[]
for _ in range(2):
    with TemporaryDirectory(dir="work") as t:
        runs.append(build(Path(t)))
assert runs[0]==runs[1]
print(json.dumps(runs[0][0],sort_keys=True))
print(runs[0][1])
