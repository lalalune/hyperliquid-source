"""Wire both existing price-shift bodies to the real spot divisor in one binary."""
from pathlib import Path
import math
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
native = here.parent/"spot-divisor-native"
sys.path.insert(0,str(native))
import check
from check import elf


def driver():
    price = (here.parent/"harness/l1/src/px_diff.rs").read_text()
    price = price[price.index("#[inline]"):price.index("#[inline(never)]\npub fn anchor")]
    price = price.replace("meta: usize","meta: &metadata::Meta")
    price = price.replace("pub fn apply_", "#[unsafe(no_mangle)]\nunsafe fn apply_")
    # tick is nonzero on hit. On miss both ladder and every successful
    # power are positive, and overflow leaves the ladder unchanged.
    price = price.replace("px_divisor(meta, asset, nonzero).get()",
                          "unsafe { std::num::NonZeroU64::new_unchecked(spot::spot(meta, asset, nonzero)).get() }")
    run = (native/"run.rs").read_text()
    run = run.replace("let px = take();","""let px = take();
        let diff = f64::from_bits(take());
        let flag = take() != 0; let path = take();""")
    run = run.replace("spot::spot(&m, pair, px)", """if path==0 {
          apply_relative_diff_checked_326(&m, pair, flag, px, diff)
        } else {
          apply_relative_diff_saturating_321(&m, pair, flag, px, diff)
        }""")
    return run+price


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
    spot,_ = check.symbol(exe,"spot")
    rnd,length = check.symbol(exe,"round")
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
    for v,callee,name in [(0x2891cb0,0x2892150,"apply_relative_diff_checked_326"),
                          (0x5a00fc0,0x5a01310,"apply_relative_diff_saturating_321")]:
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
                assert kind=="R_X86_64_PLT32" and symbol=="spot" and raw[p-1]==232
                assert dst==callee and local==spot
            log(hex(p),kind,symbol,hex(local),hex(dst),detail or "-")
            struct.pack_into("<i",expected,p,local-a-p-4)
            struct.pack_into("<i",placed,p,dst-v-p-4)
        assert next(widths,None) is None and expected==linked and placed==target
        log("placed",n,"raw differences",sum(x!=y for x,y in zip(raw,target)))
    return sorted(set(controls))


def exercise(exe):
    rows = list(cases())
    data = "".join(" ".join(map(str,row))+f" {side}\n" for row in rows for side in (0,1))
    out = sp.check_output([exe],text=True,input=data)
    errors = 0
    for row,line in zip((r for r in rows for _ in range(2)),out.splitlines(),strict=True):
        expected = oracle(row)
        assert line==expected,(row,line,expected)
        errors += ".rs " in line
    print(len(rows),"cases, returns",2*len(rows)-errors,"panics",errors,
          elf.sha(data.encode()),elf.sha(out.encode()))


def cases():
    high = (1<<64)-1
    prices = [0,1,3,2**53-1,2**53+1,high-2047,high]+[10**i+j for i in range(5,20) for j in (-1,0,1)]
    for d in [0,1,3,9,14,15,16,19,20,31,32,255]:
        for mode in (0,1,2):
            for px in prices:
                for diff in (0.,0.125,0.5,-0.5,1.,math.inf,-math.inf,math.nan,sys.float_info.max):
                    bits, = struct.unpack("<Q",struct.pack("<d",diff))
                    for flag in (0,1):
                        yield 0,1,0,d,mode,1,px,bits,flag
    for base,quote,size,wei,mode,pair,px in list(check.cases())[-36:]:
        yield base,quote,size,wei,mode,pair,px,0,1


def oracle(row):
    px,bits,flag = row[-3:]
    diff, = struct.unpack("<d",struct.pack("<Q",bits))
    shifted = float(px)*(1+(-diff if flag else diff))
    n,d = shifted.as_integer_ratio() if math.isfinite(shifted) else (0,1)
    high = (1<<64)-1
    rounded = min(high,max(1,(2*n+d)//(2*d)))
    unit = check.oracle((*row[:-3],rounded))
    if not unit.isdigit():
        return unit
    unit = int(unit)
    result = min(high,max(1,rounded-rounded%unit+flag*unit))
    return str(result)


if __name__=="__main__":
    print("RE-004 #3908 python3 -B",here/"join.py")
    with tempfile.TemporaryDirectory(dir="work") as td:
        exe = check.compile_pair(Path(td),driver())
        check.check(exe)
        controls = verify(exe)
        for pos in controls:
            try:
                verify(exe,pos)
            except (AssertionError,KeyError,ValueError):
                continue
            raise AssertionError(hex(pos))
        print("rejected linked operand and literal changes",len(controls),list(map(hex,controls)))
        exercise(exe)
