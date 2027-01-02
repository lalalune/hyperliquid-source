"""Link the four startup label calls to the shared Once dispatch."""
import runpy
from pathlib import Path
from tempfile import TemporaryDirectory

packet = Path(__file__).resolve().parent
base = runpy.run_path(str(packet.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in "sha native image rel prior lib struct json subprocess extents md windows".split()})
if not (__debug__):
    raise AssertionError()
src = packet/"label.rs"
print(sha(image), sha(src.read_bytes()), subprocess.check_output(["rustc","-V"]).decode().strip())
entry, cell, table, location = 0x15609d0, 0x64f0190, 0x63fe250, 0x63fe278
bounds = {entry:0x1560a3b, 0x1568980:0x15689ce, 0x155fd80:0x155fdce, 0x15689d0:0x1568b1b,
          0x2ae41e0:0x2ae6d66, 0x2cde430:0x2ce0dd1}
extents(bounds.copy())
with TemporaryDirectory() as t:
    objects = []
    for j in range(2):
        path = Path(t)/f"{j}.o"
        subprocess.run(["rustc","-O","--crate-type=lib","--emit=obj",src,"-o",path],check=True)
        objects.append(path.read_bytes())
    if not (objects[0]==objects[1]):
        raise AssertionError()
    o = prior["NAME"]["Object"](objects[0])
    print("two identical objects",sha(o.raw))

def select(key):
    s, = [s for s in o.syms if s[4] and key in s[0]]
    return s

def data(a,n):
    p = a-(12288 if a>=cell else 8192)
    print(hex(a),image[p:p+n].hex())
    return image[p:p+n]

if not (data(cell,32)==o.symbol_bytes(select("4NAME")) and rel[cell]==0x15689d0):
    raise AssertionError()
if not (data(table,40)==struct.pack("<5Q",0,8,8,0,0)):
    raise AssertionError()
if not ([rel[table+i] for i in (24,32)]==[0x1568980,0x155fd80]):
    raise AssertionError()
for a,col in [(location,20),(0x63fe330,49)]:
    if not (data(a,24)==struct.pack("<QQII",0,76,219,col)):
        raise AssertionError()
    if not (rel[a]==0x44e31f and image[rel[a]:rel[a]+76].endswith(b"/library/std/src/sync/once.rs")):
        raise AssertionError()
for slot,dst,name in [(0x64df9f0,0x5c87d50,"Once4call"),(0x64df830,0x1680c10,"unwrap_failed"),
                      (0x64dffd0,0x5c9d1a0,"panic_poisoned")]:
    if not (rel[slot]==dst and name in windows[dst]["label"]):
        raise AssertionError()
    print(hex(slot),hex(dst),windows[dst]["label"])

def link(a,key,bindings):
    s = select(key)
    raw = o.symbol_bytes(s)
    fields = lib["relocations"](o,s)
    out = bytearray(raw)
    if not (len(raw)==bounds[a]-a):
        raise AssertionError()
    for off,kind,add,sym in fields:
        addr, = [v for k,v in bindings.items() if (sym.endswith(k) if k.startswith(".") else k in sym)]
        if not (kind==(9 if addr in (0x64df9f0,0x64df830,0x64dffd0) else 2)):
            raise AssertionError()
        struct.pack_into("<i",out,off,addr+add-a-off)
        print(hex(a),off,kind,add,sym,hex(addr))
    target = native(a,len(raw))
    if not (out==target and fields):
        raise AssertionError()
    for off,*_ in fields:
        out[off]^=1
        if not (out!=target):
            raise AssertionError()
        out[off]^=1
    for i in md.disasm(target,a):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    return dict(start=hex(a),size=len(out),symbol=s[0],label=key,dependency=a!=entry,
                target_sha256=sha(image),source_sha256=sha(src.read_bytes()),offset=0,
                body_sha256=sha(out),object_hex=raw.hex(),placed_hex=out.hex(),
                before_equal=sum(x==y for x,y in zip(raw,target)),raw_equal=len(out),
                corruptions_rejected=len(fields),masks=[])

rows=[link(entry,"log_name",{"4NAME":cell,".0":table,".2":location,"Once4call":0x64df9f0})]
for a,key in [(0x1568980,"vtable.shim"),(0x155fd80,"call_once_force")]:
    rows.append(link(a,key,{".3":0x63fe330,"unwrap_failed":0x64df830,"panic_poisoned":0x64dffd0}))
for pc,offset in [(0x2ae6105,176),(0x2ae6227,176),(0x2ce0178,64),(0x2ce02b1,64)]:
    call,r1,r2 = list(md.disasm(native(pc,22),pc))[:3]
    slot = pc+6+int.from_bytes(call.bytes[2:],"little",signed=True)
    if not (call.bytes[:2]==b"\xff\x15" and slot==0x64e11d0 and rel[slot]==entry):
        raise AssertionError()
    for i in (call,r1,r2):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    for i,d,r in [(r1,offset,"rax"),(r2,offset+8,"rdx")]:
        if not (i.mnemonic=="mov" and i.op_str==f"qword ptr [rsp + {hex(d)}], {r}"):
            raise AssertionError()
print("initializer unlinked",select("FnOnce9call_once")[4],bounds[rel[cell]]-rel[cell])
print(json.dumps(rows,indent=2))
