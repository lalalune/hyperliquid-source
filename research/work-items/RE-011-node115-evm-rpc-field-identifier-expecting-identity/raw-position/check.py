"""Verify both repair calls, allocation and release, then compare complete Rust symbols."""
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import check_output

sys.dont_write_bytecode = True
folder = Path(__file__).resolve().parent
sys.path.insert(0, str(folder.parent/"raw-syntax"))
from replay import b, src, target, sha, decode, show, md

def run(*args):
    return check_output(args, text=True)

for name in ["raw_position.rs","raw_type.rs","raw_custom.rs"]:
    print(name, sha((src/name).read_bytes()))
for tool in ["cargo","nm","objdump","objcopy"]:
    print(run(tool,"--version").splitlines()[0])

ranges = {"repair": (0x173ed60,0x173edb5), "located": (0x5c54800,0x5c54879)}
ins = {}
for a,z in [*ranges.values(),(0x17009c0,0x1700a07),(0x17077c0,0x1707920),
            (0x17006b0,0x17009b7),(0x635de30,0x635ded5)]:
    for addr,i in decode(a,z).items():
        ins[addr] = i
        if a==0x17077c0 and addr<0x17078e1: continue
        if a==0x17006b0 and addr<0x17008ca: continue
        if a==0x635de30 and addr>0x635de49: continue
        show(i)

def imm(addr):
    return ins[addr].operands[-1].imm

for addr,dest in [(0x17078f0,0x17006b0),(0x17008d0,0x170099b),(0x1700950,0x170099b),
                  (0x17009a1,0x173ed60),(0x17078fb,0x173ed60),(0x173ed6c,0x173ed8f),
                  (0x173ed74,0x17009c0),(0x17009d6,0x5c56920),(0x5c54866,0x5c548e0),
                  (0x173edb0,0x63f0a50),(0x5c5486e,0x63f0a50)]:
    assert imm(addr)==dest
def guarded(raw):
    cmp, branch = md.disasm(raw, 0x173ed67)
    return (cmp.mnemonic=="cmp" and cmp.disp==24 and cmp.operands[-1].imm==0
            and branch.mnemonic=="jne" and branch.operands[0].imm==0x173ed8f)

guard = bytes(ins[0x173ed67].bytes + ins[0x173ed6c].bytes)
assert guarded(guard)
for index, mask in [(3, 24^32), (4, 1), (5, 1), (6, 1)]:
    corrupt = bytearray(guard)
    corrupt[index] ^= mask
    assert not guarded(corrupt)
    print("rejected", corrupt.hex())
assert [ins[a].disp for a in (0x5c54815,0x5c5481a)]==[24,32]
assert all(imm(a)==40 for a in (0x173ed7c,0x173ed9d,0x5c5481f,0x5c54853))
assert imm(0x5c5484e)==8
rels = run("readelf","-rW",target).splitlines()
for addr,dest in [(0x17008ca,0x5c54bd0),(0x170094a,0x5c50d80),(0x17009e8,0x5c54800),
                  (0x173ed86,0x635de30),(0x173eda7,0x635de30),(0x5c54824,0x6355830),
                  (0x5c54858,0x141e251),(0x5c54873,0x1680cab)]:
    i = ins[addr]
    slot = addr+i.size+i.disp
    row, = (r for r in rels if r.startswith(f"{slot:016x} "))
    print(row)
    assert "RELATIVE" in row and int(row.split()[-1],16)==dest

def build(tmp,opt):
    run("rustc","--edition=2021","-C",f"opt-level={opt}",folder/"probe.rs","-o",tmp/"probe")
    result = run(tmp/"probe")
    print(opt,result.strip())
    assert result=="preserved 648 replaced 324 prior replacements 0\n"
    run("cargo","rustc","--offline","--locked","-q","--manifest-path",folder.parent/"raw-type/Cargo.toml",
        "--target-dir",tmp,"--release","--config",'profile.release.lto="thin"',
        "--bin","typed","--","-Csave-temps")
    output = run(tmp/"release/typed")
    print(output)
    assert output.endswith("syntax 96 data 77394\n")
    rows = []
    objects = sorted((tmp/"release/deps").glob("typed-*.typed3922-*.o"))
    symbols = [(o,r.split()) for o in objects for r in run("nm","-S",o).splitlines() if len(r.split())==4]
    for name,(a,z) in ranges.items():
        key = f"8position{len(name)}{name}17h"
        (obj, (offset,size,_,label)), = (x for x in symbols if key in x[1][-1])
        assert int(offset,16)==0
        part = tmp/name
        run("objcopy","--dump-section",f".text.{label}={part}",obj,tmp/"copy")
        code = part.read_bytes()
        ref = b[a-4096:z-4096]
        assert len(code)==int(size,16) and len(code)!=len(ref)
        text = run("objdump","-dr",obj).split("<"+label+">:\n")[1].split("\n\n")[0]
        print(label,text,sep="\n")
        if name=="repair":
            assert text.count("free-0x4")==2 and "located" in text and "0x18(%rdi)" in text
        else:
            assert "malloc-0x4" in text and "$0x28,%edi" in text and "handle_alloc_error" in text
        rows.append(dict(address=hex(a),label=label,size=len(ref),target=sha(b),
                         target_body_sha256=sha(ref),source_sha256=sha((src/"raw_position.rs").read_bytes()),
                         compiler_size=len(code),compiler_hex=code.hex(),offset=0,raw_equal=False,
                         dependency="shared serialization reconstruction",comparison_mode="extent-mismatch"))
    return output,rows

runs = []
for opt in (0,3):
    with TemporaryDirectory(dir="work") as tmp:
        runs.append(build(Path(tmp),opt))
assert runs[0]==runs[1]
for row in runs[0][1]:
    print(json.dumps(row))
