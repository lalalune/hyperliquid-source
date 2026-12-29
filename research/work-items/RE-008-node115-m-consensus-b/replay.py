"""Static comparison only. Run from the repository root."""
from pathlib import Path
import hashlib
import json
import struct
import subprocess
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
p = Path(__file__).resolve().parent.relative_to(Path.cwd())
d = Path("work/m-consensus-b")
sha = lambda b: hashlib.sha256(b).hexdigest()
target = Path("artifacts/node/115/hl-node")
digest = sha(target.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
subprocess.run(["bash", p/"build.sh"], check=True)
obj = ELFFile(next(d.glob("probe.probe.*rcgu.o")).open("rb"))
src = ELFFile((d/"probe").open("rb"))
dst = ELFFile(target.open("rb"))
assert all(e["e_machine"] == "EM_X86_64" for e in (obj, src, dst))
log = [digest]

def read(e, a, n, section):
    s = e.get_section_by_name(section)
    i = a - s["sh_addr"]
    assert 0 <= i <= s["sh_size"] - n
    e.stream.seek(s["sh_offset"] + i)
    return e.stream.read(n)

def dynamic(e):
    return {r["r_offset"]: (r["r_info_type"], r["r_info_sym"], r["r_addend"])
            for r in e.get_section_by_name(".rela.dyn").iter_relocations()}

sr, tr = dynamic(src), dynamic(dst)
symbols = {s.name:s for s in src.get_section_by_name(".symtab").iter_symbols()}
fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    a, _, n = line.split()[:3]
    fde[int(a,16)] = int(n)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def refs(e, a, n):
    ins = list(md.disasm(read(e,a,n,".text"), a))
    assert sum(i.size for i in ins) == n
    return {i.address-a+i.disp_offset: i.address+i.size+op.mem.disp
            for i in ins for op in i.operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP}

def rels(s):
    r = obj.get_section_by_name(".rela"+s.name)
    return {x["r_offset"]:(x["r_info_type"], x["r_addend"],
            obj.get_section(r["sh_link"]).get_symbol(x["r_info_sym"])) for x in r.iter_relocations()}

def unique(items):
    item, = items
    return item

time = unique(s for k,s in symbols.items() if "probe..Time" in k and "3fmt" in k)
method = obj.get_section_by_name(".text."+time.name)
vt = unique(s for s in obj.iter_sections() if s.name.startswith(".data.rel.ro.")
            and s["sh_size"] == 32 and obj.get_section_by_name(".rela"+s.name)
            and 24 in rels(s) and rels(s)[24][2]["st_shndx"] == obj.get_section_index(method.name))
k, add, sym = rels(vt)[24]
assert (list(rels(vt)),k,add,sym["st_value"]) == ([24],1,0,0)
block = unique(s for s in obj.iter_sections() if s.name.startswith(".text.") and
               obj.get_section_by_name(".rela"+s.name) and any(
               x[2]["st_shndx"] == obj.get_section_index(vt.name) for x in rels(s).values()))
caller = symbols[block.name[6:]]
b = 0x5941bb0
br = refs(src,caller["st_value"],caller["st_size"])
bt = refs(dst,b,fde[b])
assert len(br) == len(bt) == 10 and br.keys() == rels(block).keys()
blob = bytearray()
rows = []
records = []

def save(name, data, addr, section, relocations):
    raw = read(dst,addr,len(data),section)
    assert data == raw
    h = sha(data)
    records.append(dict(name=name, address=addr, raw=data.hex(), relocations=relocations))
    rows.append(dict(id=f"node115-consensus-block-debug-{addr:x}", target="node115",
        component="consensus", label="Block Debug "+name, section=section, address=addr,
        size=len(data), target_body_sha256=h, source_kind="rustc 1.95.0 unmerged input section",
        source=dict(path=str(p/"objects.bin"),encoding="binary",offset=len(blob),length=len(data),body_sha256=h),
        boundary_basis="Entire rustc input section and paired Block Debug PC32 xrefs",
        evidence=str(p/"records.json"), relocations=dict(path=str(p/"records.json"),
        pointer=["objects",len(records)-1,"relocations"]) if relocations else None))
    blob.extend(data)

for (off,(kind,add,sym)), (toff,t) in zip(sorted(rels(block).items()),sorted(bt.items())):
    if not isinstance(sym["st_shndx"],int):
        continue
    section = obj.get_section(sym["st_shndx"])
    if section.name != vt.name and not (section.name.startswith(".rodata.") and
            section.data() in [b"Block", b"tx_hashes", b"parent"]):
        continue
    assert (kind,add,sym["st_value"]) == (2,-4,0)
    a = br[off]
    data = section.data()
    log.append(f"Block PC32 +{off:x} -> {a:x} / +{toff:x} -> {t:x} raw={data.hex()}")
    if section.name == vt.name:
        sv,tv = a,t
        assert t == 0x64b6b40
        continue
    assert read(src,a,len(data),".rodata") == data
    assert all(read(dst,t+i,len(data),".rodata") != data for i in (-1,1))
    save(data.decode(),data,t,".rodata",[])
assert len(rows) == 3
sf,tf = time["st_value"],0x5960990
assert read(src,sv,32,".data.rel.ro") == vt.data()
assert sr[sv+24] == (8,0,sf)
assert struct.unpack("<4Q",vt.data()) == (0,12,4,0)

def matches(addr, rel):
    slots = {i-addr:r for i,r in rel.items() if addr <= i < addr+32}
    return read(dst,addr,32,".data.rel.ro") == vt.data() and slots == {24:(8,0,tf)}

assert matches(tv,tr)
save("Time Debug vtable",vt.data(),tv,".data.rel.ro",[dict(offset=24,kind=8,width=8,addend=tf)])
log.append(f"ABS64 +18 -> Time::fmt; RELATIVE {sv+24:x}->{sf:x} / {tv+24:x}->{tf:x}")
for neighbor in (tv-32,tv+32):
    wrong = tr[neighbor+24]
    assert not matches(neighbor,tr)
    assert not matches(tv,{**tr,tv+24:wrong})
    log.append(f"REJECT adjacent {neighbor:x} and same-header slot substitution {wrong[2]:x}")
for bad in [(8,0,tf+1),(1,0,tf),(8,0,0)]:
    assert not matches(tv,{**tr,tv+24:bad})
    log.append(f"REJECT slot {bad}")

n = fde[tf]
assert n == method["sh_size"] == time["st_size"] == 392
left,right = refs(src,sf,n),refs(dst,tf,n)
assert left.keys() == right.keys() == rels(method).keys() and len(left)==10
original = read(src,sf,n,".text")
expected = read(dst,tf,n,".text")
placed = bytearray(original)
literals = {0x22:b"Time",0x53:b"(",0xb4:b"(\n",0x15b:b",\n",0x172:b")"}

def endpoint(a,t,name,va):
    s = unique(v for k,v in symbols.items() if name in k and v["st_info"]["type"]=="STT_FUNC")
    assert sr[a] == (8,0,s["st_value"]) and tr[t] == (8,0,va)
    assert s["st_size"] == fde[va]
    log.append(f"  {name} {s['st_value']:x}/{va:x} size={fde[va]}")

for off,(kind,add,sym) in sorted(rels(method).items()):
    a,t = left[off],right[off]
    assert add == -4
    log.append(f"Time +{off:x} type={kind} {a:x}/{t:x}")
    if kind == 9:
        name,va = ("NaiveDate",0x1628bc0) if "NaiveDate" in sym.name else ("NaiveTime",0x162a760)
        assert name in sym.name
        endpoint(a,t,name+"$u20$as$u20$core..fmt..Debug",va)
    elif off == 0xfb:
        assert kind == 2 and t == 0x64078f8
        assert read(src,a,48,".data.rel.ro") == read(dst,t,48,".data.rel.ro")
        for i,(name,va) in enumerate(zip(["write_str","write_char","write_fmt"],
                                         [0x1686bd0,0x1686b70,0x168aa10]),3):
            endpoint(a+i*8,t+i*8,("PadAdapterNtB6_5Write" if i==5 else "PadAdapterNtB7_5Write")+str(len(name))+name,va)
    else:
        lit = literals[off]
        assert kind == 2 and read(src,a,len(lit),".rodata") == read(dst,t,len(lit),".rodata") == lit
    struct.pack_into("<i",placed,off,t-(tf+off+4))
assert placed == expected
log.append(f"Time raw={sum(x==y for x,y in zip(original,expected))}/{n} placed={n}/{n} sha256={sha(placed)}")
log.append("REJECT +/-1 for each of three Block labels")
outputs = {"objects.bin":bytes(blob),"offline.log":("\n".join(log)+"\n").encode(),
           "records.json":dict(target_sha256=digest,objects=records),
           "candidates.json":dict(schema_version=1, windows=[], data_windows=rows)}
for filename,value in outputs.items():
    data = value if isinstance(value,bytes) else (json.dumps(value,indent=2)+"\n").encode()
    if sys.argv[1:] == ["--record"]:
        (p/filename).write_bytes(data)
    else:
        assert (p/filename).read_bytes() == data, filename
print("\n".join(log))
