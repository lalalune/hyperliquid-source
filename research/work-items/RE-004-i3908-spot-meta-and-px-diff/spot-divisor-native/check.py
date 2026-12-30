"""Full spot FDE comparison and static-model differential, Linux x86-64."""
from collections import Counter
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(here.parent/"tick-hash-chain"))
import chain
from chain import elf
import spot_scale_select_1310_115 as model

flags = ["rustc", "--edition=2024", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=1"]


def metadata():
    return (chain.source().replace("#[used]", "").replace("    pairs:", "    pub pairs:")
            .replace("other: [usize; 6]", "pub tokens: Vec<[u8;344]>, reserved: [usize;3]")
            .replace("fn main() {}", (here/"input.rs").read_text(encoding="utf-8")))


def compile_pair(tmp, main):
    sources = {"metadata.rs": metadata(), "run.rs": main, "spot.rs": (here/"spot.rs").read_text(encoding="utf-8")}
    for name, text in sources.items():
        (tmp/name).write_text(text, encoding="utf-8")
        print(name, elf.sha(text.encode()))
    builds = []
    for i in range(2):
        for args in [["--crate-type=rlib", "--emit=obj,link", "metadata.rs"],
                     ["--extern", "metadata=libmetadata.rlib", "--emit=obj,link", "run.rs"]]:
            if not i:
                print(*flags, *args)
            sp.run(flags+args, cwd=tmp, check=True)
        builds.append([elf.sha((tmp/n).read_bytes()) for n in ("metadata.o","run.o","run")])
    assert builds[0] == builds[1]
    print("two identical builds", *builds[0])
    elf.check(tmp/"metadata.o", "tick", *elf.plans["tick"])
    return tmp/"run"


def symbol(exe, name):
    rows = sp.check_output(["nm","-S",exe],text=True).splitlines()
    r, = [l.split() for l in rows if l.endswith(" "+name)]
    return int(r[0],16), int(r[1],16)


def local(image, addr, n):
    s, = [s for s in elf.sections(image) if s["flags"] & 2 and s["type"] != 8
          and s["address"] <= addr and addr+n <= s["address"]+s["size"]]
    i = addr-s["address"]+s["offset"]
    return image[i:i+n]


def check(exe):
    image = exe.read_bytes()
    obj = exe.with_suffix(".o").read_bytes()
    a, n = symbol(exe,"spot")
    t, nt = symbol(exe,"tick")
    raw = elf.section(obj,".text.spot")
    body = local(image,a,n)
    print("spot",hex(a),n,elf.sha(raw),raw.hex())
    print("linked",body.hex())
    assert n == len(raw) == 659 and nt == 180
    rel = {a:v for a,k,v in struct.iter_unpack("<QQq",elf.section(image,".rela.dyn")) if k==8}
    def edge(code):
        assert code[14:16] == b"\xff\x15"
        slot = a+20+struct.unpack_from("<i",code,16)[0]
        assert rel.get(slot) == t
        return slot
    print("linked slot",hex(edge(body)),hex(t))
    changed = bytearray(body)
    changed[16] ^= 1
    try:
        edge(changed)
    except AssertionError:
        print("rejected redirected tick")
    else:
        raise AssertionError("redirected tick")
    model.check_helper_body(elf.read(tick := model.HSTART,elf.ends[tick]-tick))
    for v, line, col in [(0x64768d8,119,33),(0x6476a30,1055,9)]:
        rec = elf.read(v,24)
        size,l,c = struct.unpack_from("<QII",rec,8)
        assert (l,c)==(line,col) and elf.read(elf.rel[v],size).endswith(b"l1/src/spot_meta.rs")
        print(hex(v),rec.hex(),line,col)
    for site,v,sha in [(0x2891d93,model.TWIN,"792e8a3774f884131f0c0d89769da77edd683e64b0bb932b101aee770994d8f8"),
                       (0x5a010a3,model.START,"a206b295b0b52b1766bd45d4605382e4ac9dbc7726aff42b681e7b26e240fa05")]:
        call = elf.read(site,5)
        assert call[0]==232 and site+5+struct.unpack_from("<i",call,1)[0]==v
        target = elf.read(v,elf.ends[v]-v)
        assert len(target)==672 and elf.sha(target)==sha
        if v==model.START:
            model.check_body(target)
        assert target[:16]==raw[:16] and target[20:45]==raw[20:45]
        assert v+20+struct.unpack_from("<i",target,16)[0]==model.HELPER_SLOT
        print(hex(site),call.hex(),hex(v),hex(elf.ends[v]),sha,target.hex())
        print("extent mismatch",n,len(target),"no aligned credit")
    records = sp.check_output(["objdump","-r","-j",".text.spot",exe.with_suffix(".o")],text=True)
    for row in records.splitlines():
        if "R_X86_64_" in row:
            print(row.strip())


def cases():
    high = 2**64-1
    prices = [0,1,high]+[10**i+j for i in range(5,20) for j in (-1,0,1)]
    for size in range(256):
        for wei in range(256):
            yield 0,1,size,wei,0,1,high
    for d in range(256):
        for px in prices:
            for mode in (0,1,2):
                yield 0,1,0,d,mode,1,px
    for base,quote in [(0,2),(2,1),(high,high),(0,1)]:
        for mode in range(3):
            for idx in (1,2,high):
                yield base,quote,1,0,mode,idx,0


def oracle(row):
    base,quote,size,wei,mode,idx,px = row
    status,value = model.helper_model(idx,2,base,int(mode!=0),base if mode==1 else ~base)
    if status=="panic":
        return "metadata.rs 72"
    status,value = model.subject_model(value,px,base,quote,2,size,wei)
    if status=="panic":
        return {"subtract_overflow":"spot.rs 27","unwrap_none":"spot.rs 26"}[value]
    return str(value)


def exercise(exe, rows, expected):
    data = "".join(" ".join(map(str,r))+"\n" for r in rows)
    out = sp.check_output([exe],input=data,text=True)
    counts = Counter()
    for row,line in zip(rows,out.splitlines(),strict=True):
        want = expected(row)
        assert line==want,(row,line,want)
        counts["return" if line.isdigit() else line]+=1
    print(len(rows),dict(counts),elf.sha(data.encode()),elf.sha(out.encode()))


if __name__ == "__main__":
    print("RE-004 #3908 python3 -B",here/"check.py")
    with tempfile.TemporaryDirectory(dir="work") as td:
        exe = compile_pair(Path(td),(here/"run.rs").read_text(encoding="utf-8"))
        check(exe)
        exercise(exe,list(cases()),oracle)
        src = exe.parent/"spot.rs"
        src.write_text(src.read_text(encoding="utf-8").replace("100_000","100_001"), encoding="utf-8")
        sp.run(flags+["--extern","metadata=libmetadata.rlib","run.rs"],cwd=exe.parent,check=True)
        row = (0,1,0,1,0,1,100000)
        bad = sp.check_output([exe],text=True,input=" ".join(map(str,row))+"\n").strip()
        assert bad=="1" and oracle(row)=="10"
        print("100001 threshold rejected",row,bad,oracle(row))
