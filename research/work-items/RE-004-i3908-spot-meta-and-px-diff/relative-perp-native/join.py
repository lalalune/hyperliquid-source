"""RE-004 #3908. Check the two complete callers with their perpetual divisor."""
from pathlib import Path
import json
import math
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
native = here.parent/"perp-divisor-native"
sys.path.insert(0,str(native))
import prove
from prove import check, elf


def driver():
    price = (here.parent/"harness/l1/src/px_diff.rs").read_text()
    price = price[price.index("#[inline]"):price.index("#[inline(never)]\npub fn anchor")]
    price = price.replace("meta: usize","meta: &Perp")
    price = price.replace("pub fn apply_", "#[unsafe(no_mangle)]\npub fn apply_")
    price = price.replace("px_divisor(", "perp(")
    run = (native/"run.rs").read_text()
    run = run.replace("let px = take();","""let px = take();
        let diff = f64::from_bits(take());
        let flag = take() != 0;
        let path = take();""")
    return run.replace("perp(&meta, asset, px).get()", """if path==0 {
            apply_relative_diff_checked_326(&meta, asset, flag, px, diff)
        } else {
            apply_relative_diff_saturating_321(&meta, asset, flag, px, diff)
        }""")+price


def verify(exe, mutation=None):
    image = exe.read_bytes()
    log = print if mutation is None else lambda *args: None
    controls = []
    def read(a,n):
        data = bytearray(check.local(image,a,n))
        if mutation is not None and a <= mutation < a+n:
            data[mutation-a] ^= 1
        return bytes(data)
    obj = exe.with_suffix(".o")
    data = obj.read_bytes()
    rel = {a:v for a,k,v in struct.iter_unpack("<QQq",elf.section(image,".rela.dyn")) if k==8}
    a,n = check.symbol(exe,"perp")
    raw = elf.section(data,".text.perp")
    linked = read(a,n)
    expected = bytearray(raw)
    assert n==len(raw)==497
    records = sp.check_output(["objdump","-r","-j.text.perp",obj],text=True)
    records = [l.split() for l in records.splitlines() if "R_X86_64" in l]
    for (pos,kind,expr),line in zip(records,[53,None,54,None],strict=True):
        p = int(pos,16)
        controls.append(a+p)
        dst = a+p+4+struct.unpack_from("<i",linked,p)[0]
        if line:
            length,l,c = struct.unpack("<QII",read(dst+8,16))
            assert l==line and read(rel[dst],length)==b"perp.rs"
            controls.append(dst+16)
            log("panic location",hex(dst),l,c)
        else:
            assert kind=="R_X86_64_GOTPCREL"
            fn = expr.split("-0x")[0]
            assert rel[dst]==check.symbol(exe,fn)[0]
            log("panic callee",hex(dst),hex(rel[dst]),fn)
        struct.pack_into("<i",expected,p,dst-a-p-4)
    assert linked==expected
    controls.append(a+0x188)
    log("linked divisor",hex(a),linked.hex())
    rnd,length = check.symbol(exe,"round")
    perp,_ = check.symbol(exe,"perp")
    original = 0x63efe40
    assert elf.rel[0x64e1890]==original and length==elf.ends[original]-original==113
    rounding = read(rnd,length)
    native_round = elf.read(original,length)
    log("original round",native_round.hex())
    rebuilt = bytearray(rounding)
    for p,dst in [(8,0x4559c0),(20,0x450e60)]:
        local = rnd+p+4+struct.unpack_from("<i",rounding,p)[0]
        assert read(local,16)==elf.read(dst,16)
        controls.extend([rnd+p,local])
        log("round constant",hex(local),hex(dst),read(local,16).hex())
        struct.pack_into("<i",rebuilt,p,dst-original-p-4)
    assert rebuilt==native_round
    log("round linked",hex(rnd),hex(original),length,rounding.hex())
    for v,callee,name in [(0x2891e00,0x2891f50,"apply_relative_diff_checked_326"),
                          (0x5a00e70,0x5a01110,"apply_relative_diff_saturating_321")]:
        a,n = check.symbol(exe,name)
        raw = elf.section(data,".text."+name)
        linked = read(a,n)
        target = elf.read(v,elf.ends[v]-v)
        assert len(target)==len(raw)==n==int(name[-3:])
        log(name,hex(a),hex(v),hex(elf.ends[v]),n)
        for label,b in [("target",target),("object",raw),("linked",linked)]:
            log(label,elf.sha(b),b.hex())
        rows = sp.check_output(["objdump","-r","-j",".text."+name,obj],text=True)
        records = [r.split() for r in rows.splitlines() if "R_X86_64_" in r]
        assert len(records)==10 and len(elf.section(data,".rela.text."+name))==240
        expected = bytearray(raw)
        placed = bytearray(raw)
        widths = iter([16,16,16,8,8,8,8,8])
        for pos,kind,expression in records:
            p = int(pos,16)
            symbol,add = expression.split("-0x")
            assert int(add,16)==4 and raw[p:p+4]==bytes(4)
            controls.append(a+p)
            dst = v+p+4+struct.unpack_from("<i",target,p)[0]
            local = a+p+4+struct.unpack_from("<i",linked,p)[0]
            detail = ""
            if kind=="R_X86_64_PC32":
                assert symbol.startswith(".LCPI")
                size = next(widths)
                literal = elf.read(dst,size)
                assert read(local,size)==literal
                controls.append(local)
                detail = literal.hex()
            elif kind=="R_X86_64_GOTPCREL":
                assert symbol=="round" and dst==0x64e1890 and rel[local]==rnd
                assert raw[p-2:p]==b"\xff\x15"
            else:
                assert kind=="R_X86_64_PLT32" and symbol=="perp" and raw[p-1]==232
                assert dst==callee and local==perp
            log(hex(p),kind,symbol,hex(local),hex(dst),detail or "-")
            struct.pack_into("<i",expected,p,local-a-p-4)
            struct.pack_into("<i",placed,p,dst-v-p-4)
        assert next(widths,None) is None and expected==linked and placed==target
        log("placed",n,"raw differences",sum(x!=y for x,y in zip(raw,target)))
        log(json.dumps(dict(label=name,va=hex(v),size=n,target_sha256=elf.sha(elf.target),
            body_sha256=elf.sha(target),source_sha256=elf.sha(raw),section=".text."+name,
            offset=0,raw_differences=[i for i in range(n) if raw[i]!=target[i]],
            dependency=None,relocations=[int(r[0],16) for r in records],placed_differences=0)))
    return sorted(set(controls))


def exercise(exe):
    high = (1<<64)-1
    prices = [0,1,3,2**32-1,2**32,2**53-1,2**53+1,high-2047,high]
    prices += [10**i+j for i in range(5,20) for j in (-1,0,1)]
    changes = [0.,0.125,0.5,-0.5,1.,math.inf,-math.inf,math.nan,sys.float_info.max,
               math.nextafter(0.5,0.),math.nextafter(0.5,1.)]
    inputs,portable,answers,expected = [],[],[],[]
    def add(row,result):
        for path in range(2):
            inputs.append(f"{row} {path}\n")
            answers.append(str(result))
    for size in range(7):
        def scale(n):
            return min(10**(6-size),10**max(0,len(str(n))-5))
        for px in prices:
            for change in changes:
                bits, = struct.unpack("<Q",struct.pack("<d",change))
                for flag in range(2):
                    shifted = float(px)*(1+(-change if flag else change))
                    n,d = shifted.as_integer_ratio() if math.isfinite(shifted) else (0,1)
                    x = min(high,max(1,(2*n+d)//(2*d)))
                    step = scale(x)
                    price = min(high,max(1,x-x%step+flag*step))
                    add(f"3 0 {size} 30000 {px} {bits} {flag}",price)
                    portable.append(f"perp {6-size} {px} {bits} {flag}\n")
                    expected.append(f"{scale(px)} {price}")
    for size in range(256):
        for flag in range(2):
            for asset in (0,30003,30002):
                result = "panic 53" if asset!=30002 else "panic 54" if size>6 else 1+flag
                add(f"3 2 {size} {asset} 0 0 {flag}",result)
    root = exe.parent
    probe = here.parent/"metadata-ticks/probe.rs"
    manifest = Path("src/node115-assets/Cargo.toml")
    print("crate inputs",elf.sha(manifest.read_bytes()),elf.sha(manifest.with_suffix(".lock").read_bytes()),
          elf.sha(probe.read_bytes()),sp.check_output(["cargo","--version"],text=True).strip())
    sp.run(["cargo","build","--offline","--locked","--release","--manifest-path",manifest,
            "--target-dir",root],check=True)
    sp.run(["rustc","--edition=2024","-O",probe,"-L",f"dependency={root}/release/deps",
            "--extern",f"node115_assets={root}/release/libnode115_assets.rlib","-o",root/"probe"],check=True)
    for binary,lines,want in [(exe,inputs,answers),(root/"probe",portable,expected)]:
        stream = "".join(lines).encode()
        out = sp.check_output([binary],input=stream)
        for i,(x,y) in enumerate(zip(out.decode().splitlines(),want,strict=True)):
            assert x==y,(lines[i],x,y)
        print(binary.name,len(want),"panics",out.count(b"panic"),elf.sha(stream),elf.sha(out))


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir="work") as td:
        exe = prove.build(Path(td),driver())
        prove.validate(exe)
        controls = verify(exe)
        for pos in controls:
            try:
                verify(exe,pos)
            except (AssertionError,KeyError,ValueError):
                continue
            raise AssertionError(hex(pos))
        print("rejected",len(controls),list(map(hex,controls)))
        exercise(exe)
