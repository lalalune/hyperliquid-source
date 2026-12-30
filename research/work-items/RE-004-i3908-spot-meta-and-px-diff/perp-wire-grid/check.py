"""RE-004. Compare the two Rust price paths, offline, on #115 grids."""
from pathlib import Path
import json
import struct
import subprocess as sp
import sys
import tempfile

import capstone

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(here.parent / "tick-caller"))
import compare as elf

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
va = 0x593d920
source = Path("research/work-items/RE-004-node115-stream-e1-orderbook-assets-logic-byte-matches/main.rs")
assets = Path("src/node115-assets")
flags = "rustc --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Csave-temps ref.rs".split()


def trace(start, end, calls):
    assert elf.ends[start] == end
    data = elf.read(start, end-start)
    code = list(md.disasm(data, start))
    assert sum(i.size for i in code) == len(data)
    print("FDE", hex(start), hex(end), elf.sha(data))
    for i in code:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))
    for site, dest in calls:
        ins, = [i for i in code if i.address == site]
        assert (ins.mnemonic, ins.op_str) == ("call", hex(dest))
        assert dest in elf.ends


def build(tmp):
    src = source.read_text(encoding="utf-8").replace("fn main()", "fn retain()") + (here/"driver.rs").read_text(encoding="utf-8")
    (tmp/"ref.rs").write_text(src, encoding="utf-8")
    print(*flags, capstone.__version__, elf.sha(source.read_bytes()), elf.sha(src.encode()))
    builds = []
    for _ in range(2):
        sp.run(flags, cwd=tmp, check=True)
        obj, = tmp.glob("ref.ref.*.rcgu.o")
        builds.append([elf.sha(obj.read_bytes()), elf.sha((tmp/"ref").read_bytes())])
    assert builds[0] == builds[1]
    print("repeat", builds[0])
    row, = [r.split() for r in sp.check_output(["nm","-S",obj],text=True).splitlines()
            if "e1_perp_meta_px_from_wire" in r]
    sec = ".text."+row[-1]
    raw = elf.section(obj.read_bytes(),sec)
    target = elf.read(va,elf.ends[va]-va)
    assert int(row[0],16)==0 and int(row[1],16)==len(raw)==len(target)==272
    rows = [r.split() for r in sp.check_output(["objdump","-r","-j",sec,obj],text=True).splitlines()
            if "R_X86_64_" in r]
    print(rows)
    offsets = [int(r[0],16) for r in rows]
    assert offsets == [249,255,262,268]
    assert [r[1] for r in rows]==["R_X86_64_PC32","R_X86_64_GOTPCREL"]*2
    assert "unwrap_failed" in rows[1][2] and "panic_const_sub_overflow" in rows[3][2]
    assert (elf.rel[0x64df830],elf.rel[0x64df848])==(0x1680c10,0x1681e40)
    for loc,line in [(0x64768a8,163),(0x6478258,287)]:
        n,l,c = struct.unpack("<QII",elf.read(loc+8,16))
        assert l==line and elf.read(elf.rel[loc],n).endswith(b"l1/src/perp_meta.rs")
    places = [0x64768a8,0x64df830,0x6478258,0x64df848]
    placed = bytearray(raw)
    for off,addr in zip(offsets,places):
        assert raw[off:off+4]==bytes(4)
        struct.pack_into("<i",placed,off,addr-va-off-4)
    assert placed==target
    for j in range(len(raw)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad!=target
    print(json.dumps(dict(target_sha256=elf.sha(elf.target),va=hex(va),size=len(raw),
        source_sha256=elf.sha(raw),rust_sha256=elf.sha(src.encode()),offset=0,section=sec,
        label="e1_perp_meta_px_from_wire",dependency=None,compiler_hex=raw.hex(),
        raw_differences=[i for i in range(len(raw)) if raw[i]!=target[i]],
        relocations=list(zip(offsets,map(hex,places))),placed_differences=0,mutations_rejected=len(raw))))
    return tmp/"ref"


def portable(tmp,driver):
    args = ["cargo","build","--locked","--offline","--manifest-path",str(assets/"Cargo.toml"),
            "--target-dir",str(tmp/"target"),"--quiet"]
    sp.run(args, check=True)
    lib = tmp/"target/debug"
    args2 = ["rustc","--edition=2024","-O","--extern",f"node115_assets={lib}/libnode115_assets.rlib",
             "-L",f"dependency={lib}/deps",str(driver),"-o",str(tmp/"run")]
    sp.run(args2,check=True)
    for cmd in [args,args2]:
        print(" ".join(cmd).replace(str(tmp),"TMP"))
    return tmp/"run"


def cases():
    top = 2**64-1
    for d in range(7):
        # From the factors at 0x2894874..0x289494e, in order of byte +29.
        p = [100,1000,10000,100000,1000000,10000000,100000000][d]
        s = 10**10//p
        def edges(unit):
            return sorted({0,1,top,2**32-1,2**32} |
                          {x//unit*unit+k for x in [unit,2*unit,2**32,top] for k in [-1,0,1]})
        for x in edges(p):
            for y in edges(s):
                for t in [None,0,p-1,p,p+1,top//p*p]:
                    a,r = divmod(x,p)
                    b,u = divmod(y,s)
                    c,v = divmod(t or 0,p)
                    price = "reject" if r or not a else str(a)
                    want = ("69" if price=="reject" else "6a" if u else
                            "69" if t is not None and (v or not c) else f"{a} {b} {c}")
                    yield [d,30001,x,y]+([] if t is None else [t]),price,want
    for d in range(256):
        for asset in [0,30000,30002,2**64-1]+([30001] if d>6 else []):
            yield [d,asset,0,1,0],"trap","trap"


def run(tmp):
    ref = build(tmp)
    exe = portable(tmp,here/"grid.rs")
    rows = list(cases())
    data = "".join(" ".join(map(str,r))+"\n" for r,_,_ in rows)
    outputs = [sp.check_output([x],input=data,text=True) for x in [ref,exe]]
    for (row,p,q),a,b in zip(rows,*(out.splitlines() for out in outputs),strict=True):
        assert a==p and b==p+" "+q,(row,p,q,a,b)
    print("cases",len(rows),"traps",outputs[0].count("trap"),"input/ref/grid",
          *[elf.sha(s.encode()) for s in [data,*outputs]])
    print("portable source",elf.sha((assets/"src/perp_grid.rs").read_bytes()))


if __name__=="__main__":
    trace(va,0x593da30,[])
    trace(0x25da0b0,0x25da1fa,[])
    trace(0x28946b0,0x2894f94,[(0x28949db,0x25da0b0)])
    trace(0x517a670,0x517af4d,[(0x517a98e,va)])
    trace(0x517b760,0x517c03d,[(0x517ba7e,va)])
    with tempfile.TemporaryDirectory(dir="work") as td:
        run(Path(td))
