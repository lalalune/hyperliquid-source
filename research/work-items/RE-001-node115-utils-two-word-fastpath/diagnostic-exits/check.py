"""Trace two startup diagnostics from clap to their terminal calls."""
from pathlib import Path
import runpy
import subprocess

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
b = runpy.run_path(str(packet.parent/"argv-parser/check.py"))
globals().update({k:b[k] for k in "image sha native rel windows md extents struct json root".split()})
factory = runpy.run_path("tools/node115_cli_command_factory.py")
spec = json.loads((root/"RE-012-node115-cli-command-factory/spec.json").read_bytes())
names = [r["name"] for r in factory["collect"](image, spec)["commands"]]
print("RE-001 #115", sha(image), names)
from capstone.x86 import X86_OP_MEM, X86_OP_REG
md.detail = True
bounds = {0x165dfb0:0x165e513,0x2ae41e0:0x2ae6d66,0x2b7b640:0x2b7b79c,
          0x2cde430:0x2ce0dd1,0x2a5e310:0x2a5e324,0x2b7bf20:0x2b7bf34}
for a in (0x1638380,0x1639750,0x1674d30,0x5c9b030,0x1680e80,0x167fa70,0x5c9b830):
    w = windows[a]
    s = w["source"]
    n = w["end"]-a
    raw = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+n]
    if not (sha(raw)==s["body_sha256"] and sha(native(a,n))==w["target_body_sha256"]):
        raise AssertionError()
    if a!=0x5c9b830:
        if not (raw==native(a,n)):
            raise AssertionError()
    print(hex(a),w["label"],n,sha(raw),sha(native(a,n)))
    bounds[a] = a+n
extents(bounds.copy())
ops = {}
for a,z in bounds.items():
    for i in md.disasm(native(a,z-a),a):
        ops[i.address] = i
    if not (i.address+i.size==z):
        raise AssertionError()


def show(pc):
    i = ops[pc]
    print(hex(pc),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    return i


def rip(i):
    return i.address+i.size+struct.unpack("<i",i.bytes[-4:])[0]


def span(a,z):
    while a<z:
        i = show(a)
        yield i
        a += i.size
    if not (a==z):
        raise AssertionError()


def copy(a,z,src,reg,dst):
    # Byte identities, including the qword whose low byte remains in AL.
    mem = {("rsp",src+k):k for k in range(56)}
    regs = {}
    for i in span(a,z):
        if not (i.mnemonic in ("mov","movups","movaps")):
            raise AssertionError()
        out,x = i.operands
        if x.type==X86_OP_MEM:
            if not (out.type==X86_OP_REG and not x.mem.index):
                raise AssertionError()
            regs[out.reg] = [mem[i.reg_name(x.mem.base),x.mem.disp+k] for k in range(x.size)]
        else:
            if not (out.type==X86_OP_MEM and not out.mem.index and x.type==X86_OP_REG):
                raise AssertionError()
            if not (len(regs[x.reg])==out.size):
                raise AssertionError()
            for k,v in enumerate(regs[x.reg]):
                mem[i.reg_name(out.mem.base),out.mem.disp+k] = v
    if not ([mem[reg,dst+k] for k in range(56)]==list(range(56))):
        raise AssertionError()
    if not (next(v for r,v in regs.items() if i.reg_name(r)=="rax")[0]==48):
        raise AssertionError()


for pc,value in [(0x1638500,15),(0x1639c40,16),(0x1674eab,3)]:
    i = show(pc)
    if not (i.mnemonic=="mov" and i.operands[0].size==1 and i.operands[0].mem.disp==48):
        raise AssertionError()
    if not (i.operands[1].imm==value):
        raise AssertionError()
for pc,expected in {
    0x165dfc7:"mov rbx, rdi",0x165e023:"movabs rbp, 0x8000000000000000",
    0x165e24d:"lea r15, [rbp + 1]",0x165e256:"lea rdi, [rsp + 0x20]",
    0x165e26b:"call 0x1630c90",0x165e270:"cmp qword ptr [rsp + 0x20], rbp",
    0x165e275:"jne 0x165e2ca",0x165e2ee:"mov qword ptr [rbx], r15",
    0x2ae4233:"movabs rbp, 0x8000000000000000",0x2ae42fb:"lea rdi, [rsp + 0x50]",
    0x2ae4311:"lea r14, [rbp + 1]",0x2ae4315:"cmp qword ptr [rsp + 0x50], r14",
    0x2ae431a:"je 0x2ae601b",0x2b7b64c:"mov rbx, rdi",0x2b7b6b2:"mov rdi, rsp",
    0x2b7b6be:"movabs rax, 0x8000000000000001",0x2b7b6c8:"cmp qword ptr [rsp], rax",
    0x2b7b6cc:"jne 0x2b7b6fb",0x2b7b6f2:"mov qword ptr [rbx], 0x10",
    0x2cde52b:"lea rdi, [rsp + 0x410]",0x2cde533:"call 0x2b7b640",
    0x2cde538:"cmp dword ptr [rsp + 0x410], 0x10",0x2cde540:"je 0x2ce00c2",
    0x2ae61b1:"xor edi, edi",0x2ce0232:"xor edi, edi"}.items():
    i = show(pc)
    if not (i.mnemonic+" "+i.op_str==expected):
        raise AssertionError()
for pc in (0x2ae430b,0x2b7b6b8):
    if not (rel[rip(show(pc))]==0x165de90):
        raise AssertionError()
copy(0x165e2ca,0x165e2ee,32,"rbx",8)
copy(0x2b7b6ce,0x2b7b6f2,8,"rbx",8)
copy(0x2ae601b,0x2ae6092,0x58,"rsp",0x380)
copy(0x2ce00c2,0x2ce00fc,0x418,"rsp",0x60)


def routes(raw):
    if not (raw[::2]==b"\x04\x3c"):
        raise AssertionError()
    return bytes(((x+raw[1])&255)<raw[3] for x in range(256))


prefix = image[0x434a2e:0x434a2e+image[0x434a2d]]
if not (prefix==b"failed to parse hl-node args: "):
    raise AssertionError()
for a,data in [(0x43460d,b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\0"),
               (0x43aaa0,b"\xc0\x0b ERROR >>> \xc0\x04 @@ \xc0\x02\n\n\0"),
               (0x43b857,b"\xc0\0"),(0x434a2d,b"\x1e"+prefix+b"\xc0\0")]:
    if not (image[a:a+len(data)]==data):
        raise AssertionError()
    print(hex(a),data)
for a,other,end,fmt,loc in [(0x2ae6092,0x2ae61be,0x2ae62ff,0x2a5e310,0x6447db8),
                            (0x2ce00fc,0x2ce023f,0x2ce0397,0x2b7bf20,0x644e158)]:
    raw = native(a,4)
    table = routes(raw)
    if not ([x for x,y in enumerate(table) if y]==[15,16]):
        raise AssertionError()
    for j in (1,3):
        bad = bytearray(raw)
        bad[j] ^= 1
        if not (routes(bad)!=table):
            raise AssertionError()
        print("rejected",bad.hex())
    if not (show(a+4).mnemonic=="jae" and ops[a+4].operands[0].imm==other):
        raise AssertionError()
    for start,stop,pattern,msg,terminal in [(a,other,0x43460d,0x43b857,0x5c9b030),
                                             (other,end,0x43aaa0,0x434a2d,0x1680e80)]:
        block = list(span(start,stop))
        calls = [rel[rip(i)] for i in block if i.mnemonic=="call"]
        if not (calls==[0x1629690,0x15609d0,0x5c9b830,0x635de30,terminal]):
            raise AssertionError()
        refs = [rip(i) for i in block if i.mnemonic=="lea" and "rip" in i.op_str]
        if not (refs[1:]==[fmt,msg,0x2e41fb0,0x24a7c50,0x2600610,pattern]+(
            [msg,loc] if start==other else [])):
            raise AssertionError()
        if not (image[refs[0]:refs[0]+22]==b"%Y-%m-%dT%H:%M:%S%.3fZ"):
            raise AssertionError()
        if not ([i.operands[0].imm for i in block if i.mnemonic=="jle"]==[
            next(i.address+i.size for i in block if i.mnemonic=="call" and rel[rip(i)]==0x635de30)]):
            raise AssertionError()
        print("calls",list(map(hex,calls)),"references",list(map(hex,refs)))
    f = list(span(fmt,fmt+20))
    if not (native(fmt,16).hex()=="4889f0488b7708488b57104889c7ff25"):
        raise AssertionError()
    if not (rel[rip(f[-1])]==0x167fa70):
        raise AssertionError()
    n,line,col = struct.unpack_from("<QII",image,loc-8192+8)
    path = image[rel[loc]:rel[loc]+n]
    print(hex(loc),hex(rel[loc]),path,line,col)
    if not ((path,line,col)==(b"node/src/hl_node.rs",179,21)):
        raise AssertionError()
    if not (image[rel[loc]+1:rel[loc]+1+n]!=path):
        raise AssertionError()

d = Path("work/diagnostic-exits")
(d/"src").mkdir(parents=True,exist_ok=True)
h = packet.parent/"help-route"
for src,out in [(h/"probe.toml","Cargo.toml"),(h/"probe.lock","Cargo.lock"),
                (packet/"probe.rs","src/main.rs"),(Path("src/hl-node/src/cli.rs"),"src/cli.rs")]:
    print(out,sha(src.read_bytes()))
    (d/out).write_bytes(src.read_bytes())
(d/"src/names").write_text("\n".join(names))
(d/"src/routes").write_bytes(table)
(d/"src/prefix").write_bytes(prefix)
cmd = ["cargo","+1.95.0","run","--offline","--locked","--quiet","--manifest-path",str(d/"Cargo.toml")]
result = subprocess.check_output(cmd,text=True)
print(result,end="")
cases = [s for s in result.splitlines() if s.startswith("fixture ")]
if not (len(cases)==33):
    raise AssertionError()
if not (sum("error-panic" in s for s in cases)==16):
    raise AssertionError()
if not (sum("warn-exit0" in s for s in cases)==17):
    raise AssertionError()
print(json.dumps(dict(target=sha(image),callers=2,kind_bytes=256,warning=[15,16],
                      fixtures=len(cases),panic=sum("error-panic" in s for s in cases),
                      projected_cli_errors=sum(s.endswith("cli-error") for s in cases))))
