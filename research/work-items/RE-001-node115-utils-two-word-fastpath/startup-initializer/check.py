"""Compare the actual TCP LazyLock initializer with the shared startup callback."""
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory

packet = Path(__file__).resolve().parent
base = runpy.run_path(str(packet.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in "sha native image rel prior lib struct json subprocess extents md windows dirs".split()})
if not (__debug__):
    raise AssertionError()
src = Path("src/net-utils/src/tcp/asynchronous.rs").read_text()
start = src.index("static PROGRAM:")
fragment = src[start:src.index("});",start)+3]
probe = """use std::sync::LazyLock;
""" + fragment + """
fn log_name() -> &'static str { &PROGRAM }
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(log_name as fn() -> &'static str);
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
}
"""
print(probe,sha(fragment.encode()))
a = 0x15689d0
if not (rel[0x64f0190]==a):
    raise AssertionError()
extents({a:a+331,0x16815e0:0x16817d7,0x1569f30:0x156a001,0x5c9a260:0x5c9a33c})
md.detail = True
def build(d):
    deps = (d/"deps").resolve()
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    with TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t/"label.rs").write_text(probe)
        subprocess.run(["rustc","+1.95.0","-O","-Clto=thin","-Csave-temps","-Coverflow-checks=yes",
                        "--edition=2021","-L",f"dependency={deps}","--extern",
                        f"tikv_jemallocator={alloc}","label.rs"],cwd=t,check=True)
        obj, = t.glob("label.label.*.rcgu.o")
        o = prior["NAME"]["Object"](obj.read_bytes())
        s, = [s for s in o.syms if s[4]==331 and "FnOnce9call_once" in s[0]]
        return o.symbol_bytes(s),lib["relocations"](o,s),s[0]

raw,fields,symbol = build(dirs[0])
if not (build(dirs[1])==(raw,fields,symbol)):
    raise AssertionError()
print(fields)
roles = {
 "current_exe":(0x64e1288,0x5c9a260),"drop_in_place":(0x1569f30,None),
 "next_back":(0x64e0938,0x5cab560),"9from_utf8":(0x64dfca8,0x16815e0),
 "_rjem_malloc":(0x64df480,0x6355830),"memcpy":(0x64df508,None),
 "_rjem_sdallocx":(0x64df4a0,0x635de30),"handle_error":(0x64df498,0x141e264),
 "_Unwind_Resume":(0x63f0a50,None)}
for name,(slot,dst) in roles.items():
    if dst:
        if not (rel[slot]==dst):
            raise AssertionError()
    if dst or name=="drop_in_place":
        w = windows[dst or slot]
        if not (name.removeprefix("9") in w["label"] and sha(native(dst or slot,w["end"]-(dst or slot)))==w["target_body_sha256"]):
            raise AssertionError()
        print(hex(slot),hex(dst or slot),w["label"])
node="artifacts/node/115/hl-node"
rows=subprocess.check_output(["readelf","-Wr",node],text=True).splitlines()
for slot,kind,name in [(0x64df508,"GLOB_DAT","memcpy@"),(0x64ee178,"JUMP_SLOT","_Unwind_Resume@")]:
    row, = [r for r in rows if r.startswith(f"{slot:016x} ")]
    if not (kind in row and name in row):
        raise AssertionError()
    print(row)
if not (native(0x63f0a50,6)==b"\xff\x25"+struct.pack("<i",0x64ee178-0x63f0a56)):
    raise AssertionError()
bindings=[]
for off,k,add,sym in fields:
    slot, = [v[0] for key,v in roles.items() if key in sym]
    if not (k==(4 if slot in (0x1569f30,0x63f0a50) else 9)):
        raise AssertionError()
    bindings.append(slot)
placed=lib["apply"](a,raw,fields,bindings)
target=native(a,331)
if not (placed!=target):
    raise AssertionError()
def decode(b,log=False):
    ins={i.address-a:i for i in md.disasm(b,a)}
    if not (sum(i.size for i in ins.values())==len(b)):
        raise AssertionError()
    if log:
        for i in ins.values():
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    return ins
for i in md.disasm(native(0x16817a7,48),0x16817a7):
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
if not (native(0x16817af,4).hex()=="31c9eb1b"):
    raise AssertionError()
if not (native(0x16817c9,8).hex()=="b901000000488908"):
    raise AssertionError()
T=decode(target,True)

def compare(code):
    # Pair all successors, including the independently rooted cleanup tail.
    C=decode(code)
    seen=set()
    work=[(0,0),(0x12d,0x12d)]
    calls=[]
    while work:
        x,y=work.pop()
        if (x,y) in seen:
            continue
        seen.add((x,y))
        u,v=C[x],T[y]
        p,q=x+u.size,y+v.size
        if u.mnemonic=="jmp":
            work.append((u.operands[0].imm-a,y))
        elif v.mnemonic=="jmp":
            work.append((x,v.operands[0].imm-a))
        elif x==0xad:
            if not (y==x and u.bytes.hex()=="833c2401" and v.bytes.hex()=="803c2400"):
                raise AssertionError()
            # Only tags 0 and 1 are produced by the UTF-8 helper.
            work.append((p,q))
        elif u.mnemonic.startswith("j"):
            left,right=u.operands[0].imm-a,v.operands[0].imm-a
            if x in (0xb1,0xbb):
                if not ((u.mnemonic,v.mnemonic)==("je","je") if x==0xb1 else (u.mnemonic,v.mnemonic)==("js","jns")):
                    raise AssertionError()
                work.extend([(left,q),(p,right)])
            else:
                if not (u.mnemonic==v.mnemonic):
                    raise AssertionError()
                work.extend([(left,right),(p,q)])
        else:
            if u.mnemonic=="call":
                if not (u.bytes[:-4]==v.bytes[:-4]):
                    raise AssertionError()
                dest=lambda i:i.address+i.size+int.from_bytes(i.bytes[-4:],"little",signed=True)
                if not (dest(u)==dest(v)):
                    raise AssertionError()
                calls.append((x,y,hex(dest(u))))
            else:
                if not (u.bytes==v.bytes):
                    raise AssertionError((x,y,u.op_str,v.op_str))
            if p<len(code) and u.mnemonic not in ("ret","ud2"):
                work.append((p,q))
    if not ({x for x,y in seen}==set(C) and {y for x,y in seen}==set(T)):
        raise AssertionError()
    if not (len(calls)==10):
        raise AssertionError()
    return sorted(calls),len(C),len(T)
print(compare(placed))
for pos in [f[0] for f in fields]+[0xb1,0xbb,0xad+3]:
    bad=bytearray(placed)
    bad[pos]^=1
    try:
        compare(bytes(bad))
    except AssertionError:
        continue
    raise AssertionError(pos)
print(json.dumps(dict(start=hex(a),size=331,target_sha256=sha(image),label="PROGRAM initializer",
    dependency=False,source_sha256=sha(probe.encode()),offset=0,symbol=symbol,compiler_hex=raw.hex(),
    placed_hex=placed.hex(),body_sha256=sha(placed),masks=[],rejected=13,exact=False,
    before_equal=sum(x==y for x,y in zip(raw,target)),raw_equal=sum(x==y for x,y in zip(placed,target)))))
