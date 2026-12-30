"""Recompile the suspended-read projection against the ready caller's two cleanup sites."""
import json
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "draw"))
from check import frame, decode, controls, node, span, digest
import builtins
check_module = sys.modules["check"]
check_module.print = lambda *args: builtins.print(" ".join(map(str,args)).rstrip())

program = b"".join((here.parent/f).read_bytes() for f in
                   ["queue-timeout-drop/outer.rs", "receive-drop/read.rs"])
ranges = [(0x2aaa0e0,0x2aaa16d),(0x2aa8ca0,0x2aa8d2d)]
for pair in [*ranges,(0x2b67e50,0x2b69279),(0x2abc7e0,0x2abc868)]:
    frame(*pair)
ops = decode([*ranges,(0x2b687a7,0x2b68885)])
pins = {0x2b687a7:"call 0x2b788e0",0x2b687c4:"je 0x2b68bb8",
        0x2b687da:"movzx eax, byte ptr [rbx + 0x270]",0x2b687e1:"cmp eax, 5",
        0x2b687e4:"je 0x2b68848",0x2b687e6:"cmp eax, 3",0x2b687e9:"jne 0x2b687f7",
        0x2b687eb:"lea rdi, [rbx + 0x278]",0x2b687f2:"call 0x2aaa0e0",
        0x2b68848:"lea rdi, [rbx + 0x2b0]",0x2b6884f:"call 0x2aa8ca0",
        0x2b6885e:"je 0x2b6886f",0x2b6886f:"mov byte ptr [rbx + 0x271], 0"}
controls(ops,pins,[(a,-1) for a in pins])
def run(*args):
    return subprocess.check_output(args,text=True)

slots = {"other":(0x64dfdc8,"5ce8da0"),"zero":(0x64dfdb8,"5ce86d0"),
         "panic_in_cleanup":(0x64df4c0,"1680cab")}
rows = run("readelf","-rW",node).splitlines()
for slot,symbol in [*slots.values(),(0x64ee178,"_Unwind_Resume@GCC_3.0")]:
    row, = [r for r in rows if r.startswith(f"{slot:016x} ")]
    assert symbol in row.split()
    print(row)
plt = run("objdump","-d","-j",".plt","--start-address=0x63f0a50",
          "--stop-address=0x63f0a56",node)
assert "64ee178" in plt and "_Unwind_Resume@plt" in plt
print(plt.strip())

def build(folder):
    source = folder/"read.rs"
    source.write_bytes(program)
    obj = folder/"read.o"
    run("rustc","--crate-type","lib","--edition=2021","-O","--emit=obj",source,"-o",obj)
    reloc = run("objdump","-r",obj)
    for prefix in [264,232]:
        block, = [b.strip() for b in reloc.split("\n\n") if "RELOCATION RECORDS FOR [.text._ZN4core3ptr" in b
                  and f"..Read$LT${prefix}_" in b.strip().splitlines()[0]]
        section = block.split("[")[1].split("]")[0]
        raw = folder/"raw"
        run("objcopy","--dump-section",f"{section}={raw}",obj)
        yield raw.read_bytes(),block

def sha(b):
    return sha256(b).hexdigest()

out = Path(sys.argv[1])
with tempfile.TemporaryDirectory() as tmp:
    first = list(build(Path(tmp)))
    assert first == list(build(Path(tmp)))
results = []
for name,(start,end),(raw,block) in zip(["ReadyHeader","ReadyBody"], ranges,first,strict=True):
    target = span(start,end)
    assert len(raw)==len(target)
    placed = bytearray(raw)
    print(name,raw.hex(),block)
    records = []
    for line in block.splitlines()[2:]:
        offset,kind,expr = line.split()
        pos = int(offset,16)
        symbol,addend = expr.split("-")
        assert int(addend,16)==4 and placed[pos:pos+4]==bytes(4)
        if kind=="R_X86_64_PLT32":
            label, = [k for k in ("release_timer","_Unwind_Resume") if k in symbol]
            dest = 0x2abc7e0 if label=="release_timer" else 0x63f0a50
        else:
            assert kind=="R_X86_64_GOTPCREL"
            label, = [k for k in slots if k in symbol]
            dest = slots[label][0]
        struct.pack_into("<i",placed,pos,dest-(start+pos+4))
        records.append(dict(offset=pos,kind=kind,label=label,destination=hex(dest),addend=-4))
    assert len(records)==6 and placed==target
    negative = placed.copy()
    for r in records:
        if r["label"]=="release_timer":
            pos = r["offset"]
            struct.pack_into("<i",negative,pos,0x2ca0790-(start+pos+4))
    print("cancellation timer negative",negative.hex(),sum(x!=y for x,y in zip(negative,target)))
    assert negative!=target
    for pos in range(len(raw)):
        bad = placed.copy()
        bad[pos] ^= 1
        assert bad!=target
    equal = sum(x==y for x,y in zip(raw,target))
    print(name,"raw",equal,"placed",len(raw),"one-bit controls",len(raw),placed.hex())
    (out/(name+".hex")).write_text(placed.hex()+"\n", encoding="utf-8")
    results.append(dict(label=name+" drop glue",component="transport",dependency="rust-core",
                        start=hex(start),end=hex(end),size=len(raw),offset=0,file=name+".hex",
                        source_sha256=sha(program),object_section_sha256=sha(raw),raw_equal=equal,
                        relocations=records,placed_equal=len(raw),placed_sha256=sha(placed),
                        target_body_sha256=sha(target),masks=[]))
(out/"results.json").write_text(json.dumps(dict(target_sha256=digest,bodies=results),indent=2)+"\n", encoding="utf-8")
baseline = here.parent.parent/"RE-012-node115-frame-read/rebuilt.hex"
for record,offset in zip(results,[1866,2139],strict=True):
    old = bytes.fromhex(baseline.read_text(encoding="utf-8"))[offset:offset+141]
    target = span(int(record["start"],16),int(record["end"],16))
    print("existing transport section",offset,sha(old),sum(a==b for a,b in zip(old,target)))
    assert sha(old)==record["object_section_sha256"]
