"""RE-002 #3929. Compare jemalloc objects to node #115."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError("assertions required")

sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(node).hexdigest() == sha
print("node #115", sha)
ends = {f["start"]: f["end"] for f in fde_extents(node)[1]}
secs = {s["name"]: s for s in sections(node)}
DR = ".data.rel.ro"


def read(name, addr, size):
    s = secs[name]
    offset = addr - s["address"]
    assert 0 <= offset <= s["size"] - size
    i = s["offset"] + offset
    return node[i:i+size]


dyn = secs[".rela.dyn"]
entries = list(struct.iter_unpack("<QQq", read(".rela.dyn", dyn["address"], dyn["size"])))
ptr = {s: a for s, k, a in entries if k == 8}

build, = Path(sys.argv[1]).glob("release/build/tikv-jemalloc-sys-*/out/build/src")
objects = {}
for name in ("arena","ehooks","jemalloc","pages","extent_mmap","extent_dss"):
    obj = ELFFile(BytesIO((build / (name+".pic.o")).read_bytes()))
    assert obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"
    objects[name] = obj
    print(name,obj.get_section_by_name(".comment").data())


def body(name,label):
    obj = objects[name]
    syms = obj.get_section_by_name(".symtab")
    sym, = syms.get_symbol_by_name(label)
    section = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == section.data_size
    fix = []
    rel = obj.get_section_by_name(".rela"+section.name)
    if rel:
        assert rel["sh_info"] == sym["st_shndx"]
        for entry in rel.iter_relocations():
            dest = syms.get_symbol(entry["r_info_sym"])
            text = dest.name
            if not text:
                assert dest["st_info"]["type"]=="STT_SECTION"
                text = obj.get_section(dest["st_shndx"]).name
            fix.append((entry["r_offset"],entry["r_info_type"],text,entry["r_addend"]))
    return section.data(),fix


def table(name,label,va,count):
    data,fix = body(name,label)
    assert read(DR,va,len(data)) == data
    print(label,hex(va),data.hex())
    assert [(i,k,a) for i,k,_,a in fix] == [(8*i,1,0) for i in range(count)]
    assert [(s-va,k) for s,k,_ in entries if va<=s<va+len(data)] == [(8*i,8) for i in range(count)]
    for i,_,dest,_ in fix:
        print(hex(va+i),dest,hex(ptr[va+i]))
    return [(dest.removeprefix(".text."),ptr[va+i]) for i,_,dest,_ in fix]


config = "_rjem_je_arena_config_default"
hooks = "_rjem_je_ehooks_default_extent_hooks"
c = 0x64da4b0
h = 0x64df1a0
assert table("arena",config,c,1) == [(hooks,h)]
assert len(body("arena",config)[0]) == 16 and read(DR,c+8,8) == (1).to_bytes(8,"little")
assert len(body("ehooks",hooks)[0]) == 72
methods = table("ehooks",hooks,h,9)


def compare(name,label,va):
    data,fix = body(name,label)
    raw = read(".text",va,ends[va]-va)
    print("FDE",hex(va),label,len(data),len(raw))
    print("build",data.hex())
    print("node",raw.hex())
    fields = set()
    edges = {}
    relaxed = set()
    for i,k,dest,a in fix:
        assert k in (2,4,22,42) and 0<=i<=len(data)-4
        fields.update(range(i,i+4))
        to = None
        if len(data)==len(raw) and label!="malloc_init_hard_a0_locked" and k in (2,4,42):
            assert a == -4
            if k == 42:
                assert data[i-2]==0x8b and raw[i-2]==0x8d
                relaxed.add(i-2)
            to = va+i+struct.unpack_from("<i",raw,i)[0]-a
            edges[i] = (dest,to)
        if k==22 and label!="malloc_init_hard_a0_locked":
            assert dest=="_rjem_je_tsd_tls"
            assert data[i-3:i] in (b"\x48\x8b\x15",b"\x48\x8b\x3d")
            assert raw[i-3:i]==bytes((0x48,0xc7,0xc0+((data[i-1]>>3)&7)))
            assert struct.unpack_from("<i",raw,i)[0]==-4264
            print("TLS",data[i-3:i+4].hex(),raw[i-3:i+4].hex())
            relaxed.update((i-2,i-1))
        print("rel",i,k,dest,a,hex(to) if to else "-")
    if len(data)!=len(raw):
        print("extent mismatch")
        return {}
    diff = {i for i,(x,y) in enumerate(zip(raw,data)) if x!=y}
    status = "different" if diff-fields else "qualified" if diff else "raw"
    print(status,len(raw)-len(diff),len(raw)-len(fields)-len(diff-fields),len(raw)-len(fields),sorted(diff-fields)[:30])
    if label!="malloc_init_hard_a0_locked":
        assert diff-fields == relaxed
    return edges


bindings = {}
for label,va in methods:
    for dest,to in compare("ehooks",label,va).values():
        assert bindings.setdefault(dest,to)==to
        if dest not in ("_rjem_je_tsd_booted","_rjem_je_arenas"):
            assert to in ends
huge = compare("arena","_rjem_je_arena_choose_huge",0x6364790)
assert huge[195] == (config,c)
assert huge[205] == ("_rjem_je_arena_init",0x634ebb0)
assert huge[18][1] == bindings["_rjem_je_arenas"]
assert huge[118] == huge[174]
compare("jemalloc","malloc_init_hard_a0_locked",0x634ece0)
compare("jemalloc","_rjem_je_arena_init",0x634ebb0)

# Recover the separate startup xref without assuming matching field offsets.
site = 0x634ef17
assert 0x634ece0 <= site < ends[0x634ece0]-7
assert read(".text",site,3)==bytes.fromhex("488d15")
assert site+7+struct.unpack("<i",read(".text",site+3,4))[0]==c
print("startup",hex(site),read(".text",site,7).hex())

# Independently check boundaries and all nine bindings against the native
# instruction extents, including ambiguity between two 16-byte wrappers.
names = [name for name,_ in methods]
assert len(set(names))==9
def dispatch(base,links):
    if links.get(base)!=h or read(DR,base+8,8)!=(1).to_bytes(8,"little"):
        return False
    for i,label in enumerate(names):
        va = links.get(h+i*8)
        data,fix = body("ehooks",label)
        if va not in ends or ends[va]-va!=len(data):
            return False
        for off,kind,dest,add in fix:
            if kind==4:
                to = va+off+struct.unpack("<i",read(".text",va+off,4))[0]-add
                if to!=bindings[dest]:
                    return False
    return True

assert dispatch(c,ptr)
assert not dispatch(c+8,ptr)
assert not dispatch(c,ptr | {c:h+8})
for i in range(9):
    slot = h+8*i
    assert not dispatch(c,ptr | {slot:ptr[slot]+1})
assert not dispatch(c,ptr | {h+24:ptr[h+32], h+32:ptr[h+24]})
print("rejected shifted config, shifted hook array, nine interior pointers and swapped commit/decommit")

# Reconcile the complete RR04 code-table self-edge population by source
# slot. Distinct copies of the same destination are distinct ELF slots.
def inside(v):
    return secs[DR]["address"] <= v < secs[DR]["address"]+secs[DR]["size"]


def rows(packet):
    path = Path(__file__).parent.parent/("RE-002-i3929-elf-"+packet)/"offline.log"
    data = path.read_text(encoding="utf-8")
    assert sha in data
    return [line.split() for line in data.splitlines() if line]


external = {s for s,k,_ in entries if k & 0xffffffff == 1}
rr = {s:v for s,v in ptr.items() if inside(s) and inside(v) and v not in external
      and v-8 not in external and (ptr.get(v) in ends or ptr.get(v+24) in ends)}
assert len(rr)==776
remaining = dict(rr)


def account(label, mapping, count):
    assert len(mapping)==count
    for slot,value in mapping.items():
        assert remaining.pop(slot)==value
    packed = b"".join(struct.pack("<QQ",s,v) for s,v in sorted(mapping.items()))
    print(label,count,sha256(packed).hexdigest(),"remaining",len(remaining))


trace = rows("tracing-metadata")
start = next(i for i,row in enumerate(trace) if row[:3]==["meta","callsite","vtable"])
account("callsite",{int(x[0],16)+72:int(x[2],16) for x in trace[start+1:start+572]},571)
account("Error",{int(x[0],16)+72:int(x[0],16) for x in rows("http-errors")
                 if x[0].startswith("0x")},166)
account("HTTP",{root+8*i:t for root in (0x640e2c8,0x643bab8,0x6453b60)
                for i,t in enumerate(range(0x6453838,0x6453b09,120))},21)
account("fork",{v+72:v for v in (0x64be670,0x64be950)},2)
account("Io",{int(x[3],16):int(x[1],16) for x in rows("upgrade-io") if x[0]=="pair"},8)
account("header",{0x63f7a48:0x63f7a20},1)
account("arena",{c:h},1)
clap = {}
for v in (0x6406c68,0x6406d98,0x6406ec8):
    assert read(DR,v,24)==read(DR,v+32,24)
    assert ptr[v]==ptr[v+32] and ptr[v+24]==ptr[v+280]
    assert all(ptr[v+i] in ends for i in [0,24,32,*range(56,288,8),296])
    clap[v+288]=v
account("DispOrder",clap,3)
assert read(DR,0x648e1f0,24)==struct.pack("<QQQ",0,8,8)
assert (ptr[0x648e208],ptr[0x648e210])==(0x14199b0,0x14196d0)
for s,value in ((0x648e5e0,1),(0x648e5f0,0)):
    assert read(".rodata",ptr[s-8],8)==struct.pack("<Q",value)
account("presence",{0x648e5e0:0x648e1f0,0x648e5f0:0x648e1f0},2)
sub=0x64c7248
assert read(DR,sub,24)==struct.pack("<QQQ",0,0,1)
assert all(ptr[sub+i] in ends for i in range(24,152,8))
assert ptr[sub+32]==0x5d00700 and ptr[sub+56]==0x5d00960
account("NoSubscriber",{0x64c72f0:sub},1)
assert not remaining
