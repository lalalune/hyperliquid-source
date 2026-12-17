"""RE-004 #3908. Multirow lookup through both linked callers and the assets crate."""
from collections import Counter
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path[:0] = [str(here.parent/d) for d in ("relative-spot-native","fixed-tick-index")]
import join
import replay as lookup
from join import check, elf


def build(tmp):
    cargo = ["cargo","build","--offline","--locked","--release","--quiet",
             "--manifest-path","src/node115-assets/Cargo.toml","--target-dir",str(tmp)]
    print(*cargo[:-1],"<temp>")
    sp.run(cargo,check=True)
    sources = {"metadata.rs":check.metadata().split("// Empty and singleton")[0]+(here/"table.rs").read_text(),
               "spot.rs":(join.native/"spot.rs").read_text(),
               "run.rs":(here/"run.rs").read_text()+"#[inline]"+join.driver().split("#[inline]",1)[1]}
    for name,src in sources.items():
        (tmp/name).write_text(src)
        print(name,elf.sha(src.encode()))
    builds = []
    for i in range(2):
        for opts in [["--crate-type=rlib","--emit=obj,link","metadata.rs"],
                     ["--extern","metadata=libmetadata.rlib","--extern",
                      "node115_assets=release/libnode115_assets.rlib","-L","dependency=release/deps",
                      "--emit=obj,link","run.rs"]]:
            if not i:
                print(*check.flags,*opts)
            sp.run(check.flags+opts,cwd=tmp,check=True)
        builds.append([elf.sha((tmp/name).read_bytes()) for name in ("metadata.o","run.o","run")])
    assert builds[0] == builds[1]
    print("duplicate rustc builds",*builds[0])
    check.chain.check(tmp/"metadata.o")
    exe = tmp/"run"
    check.check(exe)
    controls = join.verify(exe)
    assert len(controls)==30
    links(exe)
    return exe


def links(exe):
    image = exe.read_bytes()
    obj = (exe.parent/"metadata.o").read_bytes()
    symbols = sp.check_output(["nm","-S",exe],text=True).splitlines()
    plans = {va:ds for va,ds in elf.plans.values()}
    plans[check.chain.HASH] = [check.chain.WRITE]
    plans[check.chain.WRITE] = []
    pending = [(0x3d1a200,*check.symbol(exe,"tick"))]
    seen = set()
    while pending:
        va,a,n = pending.pop()
        assert va not in seen and n == elf.ends[va]-va
        seen.add(va)
        key = {0x3d1a200:"tick",0x3ed2180:"metadata5probe17h",
               check.chain.HASH:"metadata6digest17h",check.chain.WRITE:"5write17h"}[va]
        row, = [r.split() for r in symbols if key in r and int(r.split()[0],16)==a]
        sec = ".text."+row[-1]
        original = elf.section(obj,sec)
        linked = check.local(image,a,n)
        print("linked",hex(va),hex(a),n,elf.sha(linked),linked.hex())
        rebuilt = bytearray(original)
        rels = elf.section(obj,".rela"+sec) if plans[va] else b""
        for (off,info,add),dest in zip(struct.iter_unpack("<QQq",rels),plans[va],strict=True):
            assert add == -4
            disp = struct.unpack_from("<i",linked,off)[0]
            if dest in plans:
                assert info & 0xffffffff == 4 and linked[off-1]==232
                addr = a+off+4+disp
                print("direct",hex(a+off-1),hex(addr),hex(dest))
                pending.append((dest,addr,elf.ends[dest]-dest))
            struct.pack_into("<i",rebuilt,off,disp)
        assert linked == rebuilt
    assert seen == set(plans)


def fixtures():
    im = lookup.native.Image()
    try:
        for seed in range(16):
            keys = (seed+1,2)
            h,_ = lookup.native.evaluate(im,(*keys,0))
            print("keys",*keys,"token 0 hash",h)
            for group in range(8):
                start = (h+8*group*(group+1))%128
                for mode in range(6):
                    ctrl, slots = [128]*128,[0]*128
                    tag = h >> 57
                    ctrl[start] = tag
                    ctrl[(start+1)%128] = 255
                    lane = (start+14)%128
                    ctrl[lane] = tag
                    slots[lane] = [1,0,2,1,1,0][mode]
                    if mode == 3:
                        slots[start] = (1<<64)-1
                    if mode in (4,5):
                        ctrl[(lane+1)%128] = tag
                        slots[(lane+1)%128] = 2
                    ctrl += ctrl[:16]
                    result = lookup.oracle(h,0,[1,0],slots,ctrl)
                    assert result == ["1","0","bounds 2 2","bounds 18446744073709551615 2","1","bounds 2 2"][mode]
                    yield keys,slots,ctrl,result
    finally:
        im.close()


def exercise(exe):
    rows,expected,counts = [],[],Counter()
    for keys,slots,ctrl,result in fixtures():
        for size,wei in [(0,0),(2,8),(0,15),(0,19),(0,20),(0,255),(8,2)]:
            for px,diff,flag in [(1000,0.,1),(99999,0.125,0),(10**14,-0.5,1),
                                 (10**16,0.,0),(2**64-1,0.,1),(1,float("inf"),0)]:
                bits, = struct.unpack("<Q",struct.pack("<d",diff))
                rows.append(" ".join(map(str,[*keys,size,wei,px,bits,flag,*slots,*ctrl])))
                if result.startswith("bounds"):
                    safe,compiled = result,"metadata.rs 54"
                else:
                    compiled = join.oracle((0,1,size,wei,int(result),1,px,bits,flag))
                    safe = "underflow" if compiled == "spot.rs 27" else compiled
                counts["value" if safe.isdigit() else safe] += 1
                expected.extend([safe,compiled,compiled])
    stream = ("\n".join(rows)+"\n").encode()
    out = sp.check_output([exe],input=stream,timeout=60)
    for i,(got,want) in enumerate(zip(out.decode().splitlines(),expected,strict=True)):
        assert got==want,(i,got,want)
    print("cases",len(rows),"outcomes",len(expected),dict(counts))
    print("streams",elf.sha(stream),elf.sha(out))


print("RE-004 #3908 python3 -B",here/"replay_chain.py")
with tempfile.TemporaryDirectory(dir="work") as td:
    exercise(build(Path(td)))
