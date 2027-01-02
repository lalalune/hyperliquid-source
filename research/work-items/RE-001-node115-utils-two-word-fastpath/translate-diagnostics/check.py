"""RE-001 translation poll success and unwrap edges. Run at repository root."""
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy
from capstone.x86 import X86_OP_IMM, X86_OP_REG

packet = Path(__file__).resolve().parent
base = runpy.run_path(str(packet.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in "sha native image rel prior lib struct json subprocess extents md windows".split()})
if not (__debug__):
    raise AssertionError()
print(sha(image))
for addr,key in [(0x1680c30,"unwrap_failed"),(0x1629690,"Utc3now"),(0x167fa70,"Formatter3pad")]:
    w=windows[addr]
    if not (key in w["label"] and sha(native(addr,w["end"]-addr))==w["target_body_sha256"]):
        raise AssertionError()
    print(hex(addr),w["label"])
md.detail=True
extents({0x2ae41e0:0x2ae6d66,0x2cde430:0x2ce0dd1,0x422e410:0x422e72c,0x422ed40:0x422f024,
         0x2a5e310:0x2a5e324,0x2b7bf20:0x2b7bf34,0x2a9ff60:0x2aa0ce8,0x2c86fc0:0x2c86ffe})

def block(a,z,b=None):
    ins=list(md.disasm(native(a,z-a) if b is None else b,a))
    if not (sum(i.size for i in ins)==z-a):
        raise AssertionError()
    if b is None:
        for i in ins:
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    return ins

def rip(i):
    op=i.operands[-1]
    if not (i.reg_name(op.mem.base)=="rip"):
        raise AssertionError()
    return i.address+i.size+op.mem.disp

def call(i):
    if not (i.mnemonic=="call"):
        raise AssertionError()
    return i.operands[0].imm if i.operands[0].type==X86_OP_IMM else rel[rip(i)]

def failure(pc,saved,out,loc):
    save,msg,vt,site,arg,n,panic=block(pc,pc+48)
    if not (save.op_str==f"qword ptr [rsp + {hex(out)}], {saved}"):
        raise AssertionError()
    if not (rip(site)==loc and arg.operands[1].mem.disp==out):
        raise AssertionError()
    if not (n.op_str=="esi, 0x2b" and call(panic)==0x1680c30):
        raise AssertionError()
    if not (image[rip(msg):rip(msg)+43]==b"called `Result::unwrap()` on an `Err` value"):
        raise AssertionError()
    size,line,col=struct.unpack_from("<QII",image,loc-8192+8)
    if not (image[rel[loc]:rel[loc]+size]==b"node/src/hl_node.rs"):
        raise AssertionError()
    print(hex(loc),line,col,hex(rip(vt)))
    return line,col

def route(a,z,frame,inp,out,slot,drop,fmt,err,loc,saved,b=None):
    stack={}
    reg={"rsp":0}
    flags=[]
    calls=[]
    tests=[]
    for i in block(a,z,b):
        if i.mnemonic=="call":
            dest=call(i)
            calls.append(dest)
            if dest==0x422e410:
                if not ((reg["rdi"],reg["rsi"],reg["rdx"])==(0xd0,0xd8,0x64767d8)):
                    raise AssertionError()
            elif dest==0x422ed40:
                if not ((reg["rdi"],reg["rsi"],reg["rdx"],reg["rcx"])==(slot,0xe8,0xf0,0x64767c0)):
                    raise AssertionError()
                if not (stack[slot]=="state"):
                    raise AssertionError()
            elif dest==drop:
                if not (reg["rdi"]=="state"):
                    raise AssertionError()
            elif dest==0x5c9b830:
                if not (reg["rdi"]==0x43460d):
                    raise AssertionError()
                outer=reg["rsi"]
                stamp,utc,label,display,inner,wrapper=[stack[outer+j] for j in range(0,48,8)]
                date=stack[slot+32]
                if not (date in (0x605523,0x60eb8a) and stack[slot+40]==22):
                    raise AssertionError()
                if not (image[date:date+22]==b"%Y-%m-%dT%H:%M:%S%.3fZ"):
                    raise AssertionError()
                if not ((stamp,utc,display,wrapper)==(slot,0x2e41fb0,0x24a7c50,0x2600610)):
                    raise AssertionError()
                if not ((stack[label],stack[label+8])==("label","size")):
                    raise AssertionError()
                if not (stack[inner]==0x437b17):
                    raise AssertionError()
                args=stack[inner+8]
                if not ([stack[args+j] for j in range(0,32,8)]==[inp,fmt,out,fmt]):
                    raise AssertionError()
                if b is None:
                    print("outer label inner args input output",outer,label,inner,args,inp,out)
            for r in ("rax","rcx","rdx","rdi","rsi","xmm0"):
                reg.pop(r,None)
            if dest==0x422e410:
                reg["rdx"]="state"
            if dest==0x15609d0:
                reg.update(rax="label",rdx="size")
            continue
        if i.mnemonic=="test":
            tests.append(i.op_str)
            continue
        if i.mnemonic=="jne":
            if not (len(tests)==len(calls) and i.operands[0].imm==err[len(tests)-1]):
                raise AssertionError()
            if not (reg[saved]=="state"):
                raise AssertionError()
            continue
        d,s=i.operands
        if not (i.mnemonic in ("mov","movups","movaps","lea")):
            raise AssertionError()
        if s.type==X86_OP_REG:
            name=i.reg_name(s.reg)
            value=reg.get(name,name)
        elif s.type==X86_OP_IMM:
            value=s.imm
        else:
            base=i.reg_name(s.mem.base)
            off=s.mem.disp
            if i.mnemonic=="lea":
                if not (base in ("rsp","rip")):
                    raise AssertionError()
                value=off if base=="rsp" else rip(i)
            elif base==frame:
                value=off
            else:
                if not (base=="rsp"):
                    raise AssertionError()
                value=stack.get(off,"clock")
        if d.type==X86_OP_REG:
            reg[i.reg_name(d.reg)]=value
        elif i.reg_name(d.mem.base)==frame:
            flags.append((d.mem.disp,value))
        else:
            if not (i.reg_name(d.mem.base)=="rsp"):
                raise AssertionError()
            stack[d.mem.disp]=value
            if d.size==16:
                stack[d.mem.disp+8]=value+8
    if not (all(stack[base+j]==frame_off+j for base,frame_off in ((inp,200),(out,224)) for j in (0,8,16))):
        raise AssertionError()
    if not (flags==[(0x20d,0),(0x20c,0)]):
        raise AssertionError()
    if not (tests==["al, 1","rax, rax"]):
        raise AssertionError()
    if not (calls==[0x422e410,0x422ed40,drop,0x1629690,0x15609d0,0x5c9b830]):
        raise AssertionError()
    if b is None:
        if not (failure(err[0],saved,slot,loc)==(205,88)):
            raise AssertionError()
        if not (failure(err[1],"rax",slot,loc+24)==(206,71)):
            raise AssertionError()

for row in [(0x2ae4ebc,0x2ae5088,"rbx",48,16,208,0x2a9ff60,0x2a5e310,(0x2ae5f3c,0x2ae5f71),0x6447cf8,"r15"),
            (0x2cdefb5,0x2cdf170,"r13",32,0,400,0x2c86fc0,0x2b7bf20,(0x2cdfff8,0x2ce002d),0x644e098,"r14")]:
    route(*row)
    a,z=row[:2]
    for i in block(a,z,native(a,z-a)):
        if i.mnemonic in ("call","jne") or (i.mnemonic=="lea" and i.reg_name(i.operands[1].mem.base)=="rip"):
            bad=bytearray(native(a,z-a))
            bad[i.address-a+i.size-4]^=1
            try:
                route(*row,b=bad)
            except (AssertionError,KeyError):
                print("rejected",hex(i.address))
                continue
            raise AssertionError(i.address)

skip=block(0x422ed6a,0x422ed92)
if not ([i.mnemonic for i in skip]==["cmp","jne","movabs","xor","movzx","xor","or","jne","xor","jmp"]):
    raise AssertionError()
if not (skip[0].op_str=="rdx, 9" and skip[-2].op_str=="eax, eax" and skip[-1].operands[0].imm==0x422ef6a):
    raise AssertionError()
null=skip[2].operands[1].imm.to_bytes(8,"little")+bytes([skip[5].operands[1].imm])
if not (null==b"/dev/null" and block(0x422ef6a,0x422ef7c)[-1].mnemonic=="ret"):
    raise AssertionError()
def template(addr):
    return image[addr:image.index(0,addr)+1]

inner,outer=map(template,(0x437b17,0x43460d))
print(inner.hex(),outer.hex())
def render(t,*args):
    result=b""
    for value in args:
        if t[0]!=192:
            result+=t[1:1+t[0]]
            t=t[1+t[0]:]
        if not (t[0]==192):
            raise AssertionError()
        result+=value
        t=t[1:]
    if not (t==b"\0" or len(t)==t[0]+2):
        raise AssertionError()
    return result+t[1:-1]

budget=int.from_bytes(native(0x2600610+14,4),"little")
if not (budget==10000 and rel[0x64df720]==0x167fa70):
    raise AssertionError()
marker=image[0x5f2605:0x5f260a]
if not (marker==b"[...]"):
    raise AssertionError()
cases=[]
for dest in [null,b"/dev//null",b"/dev/null/",b"out.RMP",b"output.json"]:
    for char in ("x","é","界","🙂"):
        for delta in (-4,-2,-1,0,1):
            src=b"in"+b"x"*(budget-len(render(inner,b"in",dest))+delta)+char.encode()
            msg=render(inner,src,dest)
            limited=msg[:budget].decode(errors="ignore").encode()+(marker if len(msg)>=budget else b"")
            cases.append((src+b" "+dest,dest==null,render(outer,b"STAMP",b"PROGRAM",limited)))
# Force splits in both filenames, as well as the separator.
for char in ("é","界","🙂"):
    for n in range(1,len(char.encode())):
        for x,y in [(b"x"*(budget-inner[0]-n)+char.encode(),null),
                    (b"in",b"x"*(budget-len(render(inner,b"in",b""))-n)+char.encode())]:
            msg=render(inner,x,y)
            cases.append((x+b" "+y,y==null,render(outer,b"STAMP",b"PROGRAM",
                          msg[:budget].decode(errors="ignore").encode()+marker)))
cases.append((b"in.rmp "+null,True,render(outer,b"STAMP",b"PROGRAM",render(inner,b"in.rmp",null))))
state=Path("src/node115-abci/src/state.rs").read_text()
limited=Path("src/node115-base/src/limited_display.rs")
probe="""use std::path::Path;
mod limited_display {
"""+limited.read_text()+"\n}\nuse limited_display::LimitedDisplay;\n"
probe+="\n".join(l for l in state.splitlines() if l.startswith(("pub const CHECKPOINT_DEV_NULL_PATH:", "pub const CHECKPOINT_RMP_EXTENSION:")))
probe+="\n"+state[state.index("pub enum CheckpointFormat"):state.index("\n}",state.index("pub fn classify_checkpoint_path"))+2]
probe+=r"""
#[no_mangle]
pub fn display(s: &String, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.pad(s)
}
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (input, output) = line.split_once(' ').unwrap();
        let skip = matches!(classify_checkpoint_path(Path::new(output)), CheckpointFormat::SkipDevNull);
        let text = format!("{} WARN >>> {} @@ {}\n\n", "STAMP", "PROGRAM",
            LimitedDisplay(format_args!("successfully translated abci state {} -> {}", input, output)));
        println!("{skip} {text:?}");
    }
}
"""
print("source",sha(probe.encode()),"limited_display",sha(limited.read_bytes()))
with TemporaryDirectory() as tmp:
    t=Path(tmp)
    (t/"probe.rs").write_text(probe)
    builds=[]
    for j in range(2):
        subprocess.run(["rustc","+1.95.0","-O","--edition=2021","--emit=obj,link","probe.rs"],cwd=t,check=True)
        builds.append((t/"probe.o").read_bytes())
        lines=subprocess.check_output([t/"probe"],input=b"".join(x+b"\n" for x,_,_ in cases)).splitlines()
        for (x,skip,expected),line in zip(cases,lines,strict=True):
            flag,msg=line.split(b" ",1)
            if not (flag==str(skip).lower().encode() and json.loads(msg).encode()==expected):
                raise AssertionError()
            if not j:
                print(len(x),x[-17:].hex(),skip,len(expected),sha(expected))
    if not (builds[0]==builds[1]):
        raise AssertionError()
    print("fixtures per build",len(cases),sha(builds[0]))
    o=prior["NAME"]["Object"](builds[0])
    s,=[s for s in o.syms if s[0]=="display"]
    raw=o.symbol_bytes(s)
    fields=lib["relocations"](o,s)
    if not (len(fields)==1 and fields[0][:3]==(16,9,-4) and "Formatter3pad" in fields[0][3]):
        raise AssertionError()
    for a in (0x2a5e310,0x2b7bf20):
        placed=lib["apply"](a,raw,fields,[0x64df720])
        if not (placed==native(a,20) and lib["apply"](a,raw,fields,[0x64df728])!=placed):
            raise AssertionError()
        print(json.dumps(dict(start=hex(a),size=20,target_sha256=sha(image),offset=0,label="String display via pad",
            source_sha256=sha(probe.encode()),dependency="alloc/core",compiler_hex=raw.hex(),placed_hex=placed.hex(),
            before_equal=sum(x==y for x,y in zip(raw,placed)),raw_equal=20,masks=[],fields=fields)))
