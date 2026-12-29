"""Compile a minimal layout witness. No target execution or target-derived code."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

if not __debug__:
    raise SystemExit("assertions required")
d = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
image = node.read_bytes()
digest = sha(image)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest)


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True)


def one(lines, sub):
    match, = [line for line in lines.splitlines() if sub in line]
    print(match.rstrip())
    return match


print(run("rustc","+1.95.0","-Vv"))
print(run("readelf","--version").splitlines()[0])
sections = run("readelf","-WS",node)
one(sections,".text             PROGBITS        0000000001419300 1418300")
one(sections,".rodata           PROGBITS        0000000000430400 430400")
one(sections,".got              PROGBITS        00000000064df458 64dd458 00ed00")
frames = run("readelf","-wf",node)
start = 0x34affe0
for a,b in [(start,start+19),(0x37c6450,0x37c658c),(0x37c9b00,0x37c9c14),(0x1680c90,0x1680cab)]:
    one(frames,f"pc={a:016x}..{b:016x}")
for site in (0x37c6576,0x37c9bfe):
    call = image[site-4096:site-4096+5]
    print(hex(site),call.hex())
    assert call[0]==232 and site+5+int.from_bytes(call[1:],"little",signed=True)==start

panic = "_RNvNtCsgEmfK2I1SDS_4core9panicking14panic_nounwind"
entry, = [r for r in json.loads(Path("research/byte-windows.json").read_bytes())["windows"]
          if r["start"]==0x1680c90]
assert panic in entry["label"] and entry["dependency"]=="rust-core"
assert entry["target_body_sha256"]==sha(image[0x167fc90:0x167fcab])
print(entry["id"],entry["target_body_sha256"])
got = int(one(run("readelf","-Wr",node),"R_X86_64_RELATIVE                         1680c90").split()[0],16)
assert 0x64df458<=got<0x64df458+0xed00


def build(tmp):
    def cmd(*args):
        return run(*args,cwd=tmp)
    cmd("rustc","+1.95.0","-O","--crate-name","hard_quorum_policy","--crate-type","rlib",d/"policy.rs")
    for name,flags in [("default.o",[]),("probe.o",["-Cllvm-args=-inline-threshold=0"])]:
        cmd("rustc","+1.95.0","--edition","2021","--extern","hard_quorum_policy=libhard_quorum_policy.rlib",
            "--crate-type","lib","-O",*flags,"--emit=obj",d/"probe.rs","-o",name)
        symbols = cmd("readelf","-Ws",name)
        for fn,want,target in [("wide",257,316),("narrow",221,276)]:
            row = one(symbols," "+fn)
            size = int(row.split()[2])
            print(name,fn,size,target,"extent mismatch")
            assert size==(want if flags else want+13)
    symbol = one(symbols," FUNC    LOCAL ").split()
    assert symbol[1:4]==["0000000000000000","19","FUNC"] and "7into_kv" in symbol[-1]
    section = ".text.unlikely."+symbol[-1]
    rel = cmd("readelf","-Wr","probe.o")
    headers = cmd("readelf","-SW","probe.o")
    header = one(headers," "+section+" PROGBITS")
    assert int(header.split("]")[0].strip("[ "))==int(symbol[6])
    reloc = one(headers,".rela.text.unlikely.").split("]")[1].split()
    assert reloc[1]=="RELA" and reloc[-2]==symbol[6]
    block = rel.split(repr(reloc[0]))[1].split("\n\n")[0]
    print(block)
    rows = [x.split() for x in block.splitlines() if "R_X86_64" in x]
    assert [(int(x[0],16),x[2],*x[4:]) for x in rows]==[
        (4,"R_X86_64_PC32",".rodata.str.0","-","4"),(15,"R_X86_64_GOTPCREL",panic,"-","4")]
    one(rel,"R_X86_64_PC32          0000000000000000 "+section+" + 0")
    one(cmd("readelf","-wf","probe.o"),"pc=0000000000000000..0000000000000013")
    def extract(sec):
        cmd("objcopy","-O","binary","-j",sec,"probe.o","dump")
        return (Path(tmp)/"dump").read_bytes()
    return extract(section),extract(".rodata.str.0"),symbol[-1]


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    raw,msg,label = build(a)
    assert (raw,msg,label)==build(b)
assert len(raw)==19 and len(msg)==71 and image.count(msg)==1
addr = image.index(msg)
assert 0x430400<=addr<0x430400+0x76e640
print(hex(addr),msg)
target = image[start-4096:start-4096+19]


def place(data, literal, slot):
    result = bytearray(data)
    for off,dst in [(4,literal),(15,slot)]:
        assert result[off:off+4]==bytes(4)
        result[off:off+4]=(dst-4-start-off).to_bytes(4,"little",signed=True)
    return result


assert place(raw,addr,got)==target
assert place(raw,addr+1,got)!=target and place(raw,addr,got+8)!=target
for i in range(19):
    if i not in range(4,8) and i<15:
        bad = bytearray(raw)
        bad[i] ^= 1
        assert place(bad,addr,got)!=target
record = dict(target_sha256=digest, start=start, end=start+19, size=19, offset=0,
    source="compiler.hex", label=label, dependency="rust-alloc", component="bridge",
    source_sha256=sha(raw), target_body_sha256=sha(target), raw_equal=sum(x==y for x,y in zip(raw,target)),
    inputs={p:sha((d/p).read_bytes()) for p in ("probe.rs","policy.rs")},
    relocations=[dict(offset=4,kind="R_X86_64_PC32",destination=addr,addend=-4),
                 dict(offset=15,kind="R_X86_64_GOTPCREL",destination=got,addend=-4)],
    placed_equal=19, rejected=13)
print(raw.hex(),target.hex(),record["raw_equal"],"raw equal, 19 placed, 13 rejected")
(d/"compiler.hex").write_text(raw.hex()+"\n", encoding="utf-8")
(d/"record.json").write_text(json.dumps(record,indent=2)+"\n", encoding="utf-8")
