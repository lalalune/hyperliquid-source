"""Static #115 diagnostic dispatch and independent std::io probe."""
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent
h = runpy.run_path(str(root.parent/"scope-release-5ce8660"/"replay.py"))
window, edge, slot, controls = [h[k] for k in ("window","edge","slot","controls")]
obj = h["build"]("../"+root.name+"/writer.rs",[])
edge(0x5ce83a2,0x5cfc3e0)
edge(0x5cfc51f,0x5cee210)
edge(0x5cfc527,0x5cf89c0)
edge(0x5cfc52c,0x64e02e8)
slot(0x64e02e8,0x5c9b050)
site = window(0x5cfc50e,0x24)
print("report site",site.hex())
if not (site == bytes.fromhex("488d35b616c5fa488d7c240fba7d000000e8ec1cffff4889c7e894c4ffff" "ff15b63d7e00")):
    raise AssertionError()
msg = 0x5cfc515+struct.unpack_from("<i",site,3)[0]
tag = struct.unpack_from("<I",site,13)[0]
if not (msg == 0x94dbcb and tag & 1 and tag>>1 == 62):
    raise AssertionError()
literal = window(msg,tag>>1)
print(hex(msg),tag,literal.hex())
if not (literal == b"fatal runtime error: thread result panicked on drop, aborting\n"):
    raise AssertionError()
fmt = h["body"](0x1680500,0x16806c0,"std")
if not (fmt[17:35] == bytes.fromhex("4889cb4989d54989fef6c3010f8568010000")):
    raise AssertionError()
if not (fmt[0x18b:0x1ab] == bytes.fromhex("48d1eb488b46184c89f74c89ee4889da4883c4385b415c415d415e415f5dffe0")):
    raise AssertionError()
table = 0x64c65e8
for addr,dst in [(0x64df6f0,0x1680500),(0x64df6b8,0x1680e80),(0x64df4c0,0x1680cab),
                 (0x64dffc0,"write@GLIBC_2.2.5"),(0x64dffc8,"__errno_location@GLIBC_2.2.5"),
                 (0x64c6428,0x94d44a),(0x64df570,0x16817e0)]:
    slot(addr,dst)
zero = window(0x94d44a,28)
if not (zero == b"failed to write whole buffer"):
    raise AssertionError()
print("zero",zero.hex(),window(0x64c6428,24).hex())
if not (struct.unpack("<QQ",window(0x64c6430,16)) == (28,23)):
    raise AssertionError()

def refs(section):
    rel = obj.get_section_by_name(".rela"+section.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        sub = obj.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"],int) else None
        name = sym.name or sub.name
        print(section.name,r["r_offset"],r["r_info_type"],name,r["r_addend"])
        if not (sym["st_value"]==0):
            raise AssertionError()
        yield r["r_offset"],r["r_info_type"],name,r["r_addend"],sub

def compare(section,a,b,key,spec):
    target = h["body"](a,b,key)
    raw = section.data()
    print("object",section.name,len(raw),raw.hex(),"target",len(target),target.hex())
    placed = bytearray(raw)
    children = {}
    for (off,kind,name,add,sub),(pos,k,fragment,dest) in zip(refs(section),spec,strict=True):
        if not ((off,kind,add)==(pos,k,-4) and fragment in name):
            raise AssertionError()
        struct.pack_into("<i",placed,off,dest-a-off-4)
        print(hex(a+off),hex(dest))
        children[dest] = sub
    controls(placed,target)
    print("raw",sum(x==y for x,y in zip(raw,target)),"placed",len(target),"masks 0")
    return children

report = obj.get_section_by_name(".text.report")
parts = compare(report,0x5cee210,0x5cee29e,"cu-w18",[
    (27,2,".data.rel.ro",table),(36,9,"core3fmt5write",0x64df6f0),
    (71,4,"io..error..Error",0x5cf1a20),(86,2,".rodata",0x94d6f8),
    (93,2,".data.rel.ro",0x64c6618),(104,9,"panic_fmt",0x64df6b8),
    (124,4,"io..error..Error",0x5cf1a20),(132,4,"_Unwind_Resume",0x63f0a50),
    (138,9,"panic_in_cleanup",0x64df4c0)])
if not ("0072cc1c " in next(l for l in h["frames"].splitlines() if "pc=0000000005cee210.." in l)):
    raise AssertionError()
f = h["target"].get_section_by_name(".eh_frame")["sh_addr"]+0x72cc1c+17
if not (window(f-1,1)==b"\x04" and f+struct.unpack("<i",window(f,4))[0]==0x403cb0):
    raise AssertionError()
lsda = obj.get_section_by_name(".gcc_except_table.report").data()
if not (len(lsda)==36):
    raise AssertionError()
print("LSDA",lsda.hex())
controls(lsda,window(0x403cb0,36))
location = parts[0x64c6618]
(off,k,name,add,path), = refs(location)
if not ((off,k,add)==(0,1,0)):
    raise AssertionError()
slot(0x64c6618,0x43870c)
for addr,raw in [(0x94d6f8,parts[0x94d6f8].data()),(0x64c6618,location.data()),
                 (0x43870c,path.data()[:73]),(table,parts[table].data())]:
    print(hex(addr),len(raw),raw.hex())
    controls(raw,window(addr,len(raw)))
if not (len(parts[table].data())==48 and len(location.data())==24):
    raise AssertionError()
methods = {}
for (off,k,name,add,method),(pos,frag,dst) in zip(refs(parts[table]),[
        (0,"drop_in_place",0x5cf1e40),(24,"write_str",0x5cf3090),
        (32,"write_char",0x5cf17c0),(40,"write_fmt",0x5cf1940)],strict=True):
    if not ((off,k,add)==(pos,1,0) and frag in name):
        raise AssertionError()
    slot(table+off,dst)
    methods[dst]=method
compare(methods[0x5cf1e40],0x5cf1e40,0x5cf1e4e,"tokio-timer",[(9,4,"io..error..Error",0x5cf1a20)])
compare(methods[0x5cf1940],0x5cf1940,0x5cf1953,"tokio-timer",
        [(9,2,parts[table].name,table),(15,9,"core3fmt5write",0x64df6f0)])
for a,b,key in [(0x5cf3090,0x5cf3183,"rust-vendor-w5-rust-std"),
                (0x5cf17c0,0x5cf1934,"rust-vendor-w5-rust-core")]:
    body = h["body"](a,b,key)
    candidate = methods[a].data()
    print("extent mismatch",hex(a),len(candidate),candidate.hex(),len(body),body.hex())
    if not (len(candidate)!=len(body)):
        raise AssertionError()
    list(refs(methods[a]))
for va,reg,dest in [(0x5cf30b6,"rbp",0x64dffc0),(0x5cf30bd,"r13",0x64dffc8)]:
    i = next(h["md"].disasm(window(va,7),va))
    if not (i.mnemonic=="mov" and i.op_str.startswith(reg+",") and va+7+i.operands[1].mem.disp==dest):
        raise AssertionError()
if not (window(0x5cf30d5,13)==bytes.fromhex("bf020000004c89fe4c89f2ffd5")):
    raise AssertionError()
if not (window(0x5cf3100,3)==bytes.fromhex("41ffd5")):
    raise AssertionError()
if not (window(0x5cf311d,5)==bytes.fromhex("83f8047518")):
    raise AssertionError()
if not (window(0x5cf3133,7)==bytes.fromhex("488d1dee327d00")):
    raise AssertionError()
if not (0x5cf313a+struct.unpack("<i",window(0x5cf3136,4))[0]==0x64c6428):
    raise AssertionError()
edge(0x5cf3125,0x5cee460)
edge(0x5cf3147,0x5cf1a20)
edge(0x5cf3171,0x64df570)
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"tests"
    subprocess.run(["rustc","--edition=2021","--test","writer.rs","-o",exe],cwd=root,check=True)
    if not ("1 passed; 0 failed" in subprocess.check_output([exe],text=True)):
        raise AssertionError()
print("183 partial paths and empty case passed")
