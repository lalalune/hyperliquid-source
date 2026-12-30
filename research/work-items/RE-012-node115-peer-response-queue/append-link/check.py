"""RE-012 peer append. Run from repository root with two fresh build directories."""
import hashlib, json, re, struct, subprocess, sys
from pathlib import Path

if sys.flags.optimize:
    raise SystemExit("Run without -O")
here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
run = lambda *args: subprocess.check_output(args, text=True)
elf = node.read_bytes()
assert sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 node #115", sha(elf), sys.version.split()[0], run("rustc","-V").strip(),
      run("objdump","-v").splitlines()[0])
base = 0x2486360
census = here.parents[1] / "RE-002-node115-sysroot-residual-census"
row = json.loads((census/"census.json").read_text(encoding="utf-8"))["records"][611]
assert row["start"] == base and row["end"] == base+1058
prior = here.parents[1] / "RE-002-node115-sysroot-imports-link"
old = (prior/"linked-code.bin").read_bytes()[343391:343391+1058]
assert sha(old) == "7e5a3208eb251f743015a9402442dd84694a5d7c5746753872be2cc3ae7b97e8"
frames = run("readelf","-wf",node)
for a,z in [(base,base+1058),(0x231e050,0x231e0de),(0x2cc1120,0x2cc971b)]:
    line, = [l for l in frames.splitlines() if f"pc={a:016x}..{z:016x}" in l]
    print(line)
dyn = run("readelf","-Wr",node)
for slot, name in [(0x64df568,"memmove@"),(0x64df508,"memcpy@"),(0x64ee178,"_Unwind_Resume@"),
                   (0x64df520,"1681da0"),(0x64df770,"1680bd0"),
                   (0x64315f0,"44f0e9"),(0x6432860,"4354fc")]:
    line, = re.findall(f"^{slot:016x} .*",dyn,re.M)
    assert (name in line if '@' in name else 'RELATIVE' in line and line.endswith(' '+name))
    print(line)
assert "_Unwind_Resume@plt" in run("objdump","-d","--start-address=0x63f0a50","--stop-address=0x63f0a56",node)
assert elf[0x2cc5a35:0x2cc5a41] == bytes.fromhex("488d14864c89efe81ff97bff")
assert elf[0x248a67f:0x248a68d] == bytes.fromhex("488d3d683516fe488d15635ffa03")
seen = set()
for w in json.load(open("research/byte-windows.json"))["windows"]:
    if w["start"] in (0x231e050,0x1680bd0,0x1681da0):
        s = w["source"]
        seen.add(w["start"])
        b = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+s["length"]]
        assert sha(b)==s["body_sha256"]==w["target_body_sha256"]
        assert b == elf[w["start"]-4096:w["end"]-4096]
        print(w["id"],sha(b))
assert seen == {0x231e050,0x1680bd0,0x1681da0}
# Explicit placement assumptions. No target instruction operands enter the linker.
dest = [0x64df568,0x64df508,0x5eebee,0x64315f0,0x64df770,0x231e050,
        0x6432860,0x64df520,0x6432860,0x64df520,0x6432860,0x64df520,0x63f0a50,0x63f0a50]

def section(obj, name):
    line, = [l.split() for l in run("objdump","-h",obj).splitlines() if l.split()[1:2]==[name]]
    off, size = int(line[5],16), int(line[2],16)
    return obj.read_bytes()[off:off+size]

def refs(obj, name):
    block = run("objdump","-r",obj).split("RELOCATION RECORDS FOR ["+name+"]:")[1]
    return [l.split() for l in block.split("\n\n")[0].splitlines()[2:] if l.strip()]

def build(root):
    obj = Path(root)/"x86_64-unknown-linux-gnu/release/deps"/row["object"]
    unit = lambda n: obj.with_name(obj.name.replace("cgu.06",f"cgu.{n}"))
    name = ".text."+row["symbol"]
    raw = section(obj,name)
    assert sha(raw)==row["source_body_sha256"]
    fields = refs(obj,name)
    names = []
    for (off,k,v),r in zip(fields,row["relocations"],strict=True):
        assert (int(off,16),k)==(r["offset"],{2:"R_X86_64_PC32",4:"R_X86_64_PLT32",9:"R_X86_64_GOTPCREL"}[r["kind"]])
        assert v.endswith("-0x0000000000000004")
        names.append(v.split("-")[0])
    assert names[:2]==["memmove","memcpy"] and names[4].endswith("expect_failed")
    assert "do_reserve_and_handle" in names[5] and names[12:]==["_Unwind_Resume"]*2
    assert names[6:12]==[names[6],names[7]]*3 and names[7].endswith("panic_const_add_overflow")
    msg = section(obj,".rodata."+names[2])
    assert msg==b"capacity overflow"==elf[dest[2]:dest[2]+17]
    for i,o,path in [(3,obj,0x44f0e9),(6,unit("11"),0x4354fc)]:
        loc = ".data.rel.ro."+names[i]
        data = section(o,loc)
        assert data==elf[dest[i]-8192:dest[i]-8192+24]
        (off,k,sym), = refs(o,loc)
        assert int(off,16)==0 and k=="R_X86_64_64"
        line, = [l.split() for l in run("objdump","-t",o).splitlines() if l.endswith(" "+sym)]
        start = int(line[0],16)
        length,line_no,col = struct.unpack_from("<QII",data,8)
        filename = section(o,line[3])[start:start+length]
        assert filename==elf[path:path+length]
        print(hex(dest[i]),data.hex(),filename.decode(),line_no,col)
    reserve = ".text.unlikely."+names[5]
    helper = bytearray(section(unit("12"),reserve))
    for (off,k,v),addr in zip(refs(unit("12"),reserve),[0x64df498,0x231dc90,0x64df498],strict=True):
        assert ("finish_grow" if addr==0x231dc90 else "handle_error") in v
        assert v.endswith("-0x0000000000000004")
        pos = int(off,16)
        struct.pack_into("<i",helper,pos,addr-0x231e050-pos-4)
    assert helper==elf[0x231d050:0x231d0de]
    print("reserve",sha(helper),"append",sha(raw))
    return raw,fields

assert len(sys.argv)==3 and Path(sys.argv[1]).resolve()!=Path(sys.argv[2]).resolve()
raw, fields = build(sys.argv[1])
assert build(sys.argv[2])==(raw,fields)
def link(addresses):
    result = bytearray(raw)
    for (off,_,_),addr in zip(fields,addresses,strict=True):
        pos = int(off,16)
        assert raw[pos:pos+4]==bytes(4)
        struct.pack_into("<i",result,pos,addr-base-pos-4)
    return result

linked = link(dest)
target = elf[base-4096:base-4096+1058]
for field,addr in zip(fields,dest):
    print(*field,hex(addr))
for label,code in [("unlinked",raw),("previous",old),("linked",linked)]:
    print(label,sha(code),sum(a==b for a,b in zip(code,target,strict=True)),"/1058")
assert linked==target
for i in range(len(dest)):
    wrong = dest.copy()
    wrong[i] += 1
    assert link(wrong)!=target
wrong = [0x643a6a8 if a==0x6432860 else a for a in dest]
assert elf[0x64386a8:0x64386c0]==elf[0x6430860:0x6430878]
assert link(wrong)!=target
linked[0]^=1
assert linked!=target
print("Rejected 14 shifted bindings, alternate enumerate Location, changed prologue")
print("raw",raw.hex())
print("target",target.hex())
output = here/"linked.hex"
if output.exists():
    assert bytes.fromhex(output.read_text(encoding="utf-8"))==link(dest)
else:
    output.write_text(link(dest).hex()+"\n", encoding="utf-8")
