"""RE-001 startup log arguments and byte budget. Static ELF reads only."""
import runpy
from pathlib import Path
from tempfile import TemporaryDirectory
from capstone.x86 import X86_REG_RIP, X86_REG_RSP, X86_OP_REG

packet = Path(__file__).resolve().parent
base = runpy.run_path(str(packet.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in "sha native image rel prior struct json subprocess extents md windows".split()})
assert __debug__
md.detail = True
probe = packet/"probe.rs"
print(sha(image), sha(probe.read_bytes()), sha(Path("src/node115-base/src/limited_display.rs").read_bytes()))
wrapper, writer = 0x2600610, 0x14cd3b0
bounds = {0x2ae41e0:0x2ae6d66, 0x2cde430:0x2ce0dd1, wrapper:wrapper+120, writer:writer+73}
extents(bounds.copy())

def show(i):
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())

def address(i):
    return i.address+i.size+i.operands[-1].mem.disp

def checked(a):
    w = windows[a]
    src = w["source"]
    raw = Path(src["path"]).read_bytes()
    if src.get("encoding")=="hex":
        raw = bytes.fromhex(raw.decode())
    raw = raw[src["offset"]:src["offset"]+w["end"]-a]
    assert sha(raw)==src["body_sha256"]
    assert sha(native(a,len(raw)))==w["target_body_sha256"]
    print(hex(a),w["label"],sha(raw))
    return raw

for a in [writer,0x1688720,0x1680500,0x24a7c50]:
    raw = checked(a)
    if a==0x24a7c50:
        link = windows[a]["relocations"]
        field, = json.loads(Path(link["path"]).read_bytes())["records"][3]["relocations"]
        assert (field["offset"],field["kind"],field["addend"])==(15,9,-4)
        assert len(raw)==19 and rel[0x64df720]==0x167fa70
        raw = raw[:-4]+struct.pack("<i",0x64df720-a-19)
    assert raw==native(a,len(raw))
table = 0x6433888
assert rel[table+24]==writer and rel[table+32]!=writer
assert rel[0x64e0120]==0x1688720 and rel[0x64df6f0]==0x1680500
raw = checked(wrapper)
fields = json.loads(Path(windows[wrapper]["evidence"]).read_bytes())["records"][0]["relocations"]
placements = [0x64e0120,table,0x43b857,0x64df6f0,0x5f2605]

def linked(slots):
    code = bytearray(raw)
    for f,s in zip(fields,slots,strict=True):
        pos = f["offset"]
        assert f["width"]==4 and f["kind"] in (2,9)
        struct.pack_into("<i",code,pos,s+f["addend"]-wrapper-pos)
    return bytes(code)

placed = linked(placements)
assert placed==native(wrapper,120)
for idx in range(5):
    bad = placements.copy()
    bad[idx]+=1
    assert linked(bad)!=placed
for a in [wrapper,writer]:
    for i in md.disasm(native(a,bounds[a]-a),a):
        show(i)
budget = int.from_bytes(placed[14:18],"little")
marker = image[placements[-1]:placements[-1]+5]
assert budget==10000 and marker==b"[...]"
print(json.dumps(dict(target=sha(image),start=hex(wrapper),size=len(raw),label="LimitedDisplay<Arguments>",
    source=windows[wrapper]["source"],placed_hex=placed.hex(),raw_equal=len(placed),masks=[],
    before_equal=sum(a==b for a,b in zip(placed,raw)),slots=list(map(hex,placements)),rejected=5), sort_keys=True))

# Track each argument address independently through the straight-line setup.
for start,end,outer,inner,label,warn in [
    (0x2ae6105,0x2ae618e,80,48,176,True),(0x2ae6227,0x2ae62b0,80,48,176,False),
    (0x2ce0178,0x2ce020f,768,32,64,True),(0x2ce02b1,0x2ce0348,768,32,64,False)]:
    regs, stack = {}, {}
    for i in md.disasm(native(start,end+6-start),start):
        show(i)
        if i.mnemonic=="call":
            assert rel[address(i)]=={start:0x15609d0,end:0x5c9b830}[i.address]
            continue
        d,s = i.operands
        if i.mnemonic=="mov" and i.op_str=="rax, rsp":
            regs["rax"] = 0
            continue
        if i.mnemonic=="lea":
            assert s.mem.base in (X86_REG_RIP,X86_REG_RSP)
            regs[i.reg_name(d.reg)] = address(i) if s.mem.base==X86_REG_RIP else s.mem.disp
        else:
            assert i.mnemonic=="mov" and s.type==X86_OP_REG and d.mem.base==X86_REG_RSP
            r = i.reg_name(s.reg)
            stack[d.mem.disp] = regs.get(r,r)
    assert i.address==end and regs["rsi"]==outer and regs["rdi"]==(0x43460d if warn else 0x43aaa0)
    assert [stack[label],stack[label+8]]==["rax","rdx"]
    assert [stack[outer+j] for j in range(8,48,8)]==[0x2e41fb0,label,0x24a7c50,inner,wrapper]
    assert stack[inner]==(0x43b857 if warn else 0x434a2d)
    assert stack[stack[inner+8]+8]==(0x2a5e310 if outer==80 else 0x2b7bf20)

    if not warn:
        a,z = (0x2ae62d3,0x2ae62ff) if outer==80 else (0x2ce036b,0x2ce0397)
        block = list(md.disasm(native(a,z-a),a))
        for i in block:
            show(i)
        x,y,fmt,loc,args,panic = block
        assert address(fmt)==stack[inner] and rel[address(panic)]==0x1680e80
        assert x.operands[0].mem.disp==args.operands[1].mem.disp==y.operands[0].mem.disp-8
        for j,i in enumerate((x,y)):
            r = i.reg_name(i.operands[1].reg)
            assert regs.get(r,r)==stack[stack[inner+8]+8*j]

def template(a):
    return image[a:image.index(0,a)+1]

def expand(a,args):
    b = template(a)
    result = bytearray()
    for arg in args:
        if b[0]!=192:
            result.extend(b[1:b[0]+1])
            b = b[b[0]+1:]
        assert b[0]==192
        result.extend(arg)
        b = b[1:]
    assert len(b)==1 or len(b)==b[0]+2
    return bytes(result)+b[1:-1]

cases = []
for kind,outer,inner in [("warn",0x43460d,0x43b857),("error",0x43aaa0,0x434a2d)]:
    left = budget-len(expand(inner,[b""]))
    for char in ("x","é","界","🙂"):
        for delta in range(-4,2):
            msg = b"x"*(left+delta)+char.encode()
            text = expand(inner,[msg])
            limited = text[:budget].decode(errors="ignore").encode()+(marker if len(text)>=budget else b"")
            expected = expand(outer,[b"2026-01-01T00:00:00.000Z",b"node.fixture",limited])
            cases.append((kind.encode()+b" "+msg,expected))
with TemporaryDirectory() as t:
    objs = []
    for j in range(2):
        exe = Path(t)/f"run{j}"
        obj = Path(t)/f"run{j}.o"
        subprocess.run(["rustc","--edition=2021","-O",f"--emit=obj={obj},link={exe}",probe],check=True)
        objs.append(obj.read_bytes())
        output = subprocess.check_output([exe],input=b"".join(x+b"\n" for x,_ in cases)).splitlines()
        for (x,y),out in zip(cases,output,strict=True):
            assert json.loads(out).encode()==y
            if not j:
                print(x[:5],len(x),x[-4:].hex(),len(y),y[-12:].hex(),sha(y))
    assert objs[0]==objs[1]
    o = prior["NAME"]["Object"](objs[0])
    for s in o.syms:
        if s[4] and "limited_display" in s[0]:
            print("standalone extent",s[0],s[4])
    for a in (0x43460d,0x43aaa0,0x434a2d,0x43b857):
        b = template(a)
        assert b in o.raw
        print(hex(a),b.hex(),o.raw.index(b))
    print("two builds",sha(o.raw),"fixtures",len(cases))
