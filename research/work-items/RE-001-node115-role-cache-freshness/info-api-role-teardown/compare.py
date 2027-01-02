"""Compare role LRU initialization and exception data from ThinLTO objects."""
from pathlib import Path
from subprocess import check_output
from hashlib import sha256
from struct import pack, unpack_from
import sys
import re

def command(*args):
    return check_output(args, text=True)

def digest(data):
    return sha256(data).hexdigest()

node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
if not (__debug__ and digest(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-012 info-api Linux x86-64 #115", digest(elf), sys.version.split()[0])
for tool in ["objdump", "readelf", "rustc", "cargo"]:
    print(command(tool, "--version").splitlines()[0])
import json
base, end = 0x24ae7b0, 0x24ae858
index = Path("work/index/node-115-fde.tsv").read_text().splitlines()
for start, stop in [(base,end),(0x25055d0,0x2505b68),(0x24e7690,0x24e77fa),(0x2a349b0,0x2a34a4c)]:
    row, = [r for r in index if r.startswith(f"{start:#x}\t{stop:#x}\t")]
    if start == base:
        lsda = int(row.split()[6],16)
    print(row)
target = elf[base-4096:end-4096]
print("target",digest(target),target.hex())
prior = Path("research/work-items/RE-002-node115-harness-rematch-06")
old, = [r for r in json.loads((prior/"census.json").read_text())["records"] if r["start"]==base]
if not (old["target_body_sha256"]==digest(target)):
    raise AssertionError()
print(old["label"],[r for r in old["references"] if r[0]=="?"])
for site, callee in [(0x2aed84b,0x25055d0),(0x2cb8e6b,0x25055d0),(0x2505b34,base),(0x24ae7bf,0x24e7690)]:
    code = elf[site-4096:site-4096+5]
    if not (code[0]==232 and site+5+unpack_from("<i",code,1)[0]==callee):
        raise AssertionError()
    print(hex(site),code.hex(),hex(callee))
rel = command("readelf","-rW",node)
relative = {int(a,16):int(b,16) for a,b in re.findall(
    r"^([a-f0-9]+)\s+\S+\s+R_X86_64_RELATIVE\s+([a-f0-9]+)",rel,re.M)}
slot, = [int(r.split()[0],16) for r in rel.splitlines()
         if "JUMP_SLOT" in r and "_Unwind_Resume@" in r]
plt = 0x63f0a50
stub = elf[plt-4096:plt-4096+6]
if not (stub[:2]==b"\xff\x25" and plt+6+unpack_from("<i",stub,2)[0]==slot):
    raise AssertionError()
print("unwind",hex(plt),stub.hex(),hex(slot))
got = {"_rjem_sdallocx":0x635de30,"panic_const_add_overflow":0x1681da0,"panic_in_cleanup":0x1680cab}
direct = {"lru..LruCache":0x24e7690,"drop_inner_table":0x2a349b0,"_Unwind_Resume":plt}

def check(data, expected):
    if not (data == expected):
        raise AssertionError()
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        if not (bad != expected):
            raise AssertionError()
    print("single-byte controls",len(data))

def compare(root):
    objects = {}
    found = []
    for path in Path(root).glob("target/x86_64-unknown-linux-gnu/release/deps/*bin*lib_hb16*.rcgu.o.rcgu.o"):
        table = command("objdump","-h",path)
        sections = {name:(int(off,16),int(size,16)) for name,size,off in re.findall(
            r"^\s*\d+\s+(\S+)\s+(\w+)\s+\w+\s+\w+\s+(\w+)",table,re.M)}
        objects[path] = sections
        for name in sections:
            if name.startswith(".text.") and "..Holder$GT$" in name:
                found.append((path,name,sections))
    (path,name,sections), = found
    obj = path.read_bytes()
    def section(label):
        off,size = sections[label]
        return obj[off:off+size]
    raw = section(name)
    print(path.name,name,len(raw),digest(raw),raw.hex())
    print("lock",digest((Path(root)/"h/Cargo.lock").read_bytes()))
    if not (len(raw)==len(target) and digest(raw)==old["source_body_sha256"]):
        raise AssertionError()
    table = section(name.replace(".text.",".gcc_except_table."))
    if not (len(table)==32 and lsda==0x2208ac):
        raise AssertionError()
    print("LSDA",hex(lsda),digest(table),table.hex(),elf[lsda:lsda+32].hex())
    check(table,elf[lsda:lsda+32])
    def location(sym):
        label = ".data.rel.ro."+sym
        owner, = [p for p in objects if label in objects[p]]
        off,size = objects[owner][label]
        record = owner.read_bytes()[off:off+size]
        if not (size==24 and record[:8]==bytes(8)):
            raise AssertionError()
        _,length,line,column = unpack_from("<QQII",record)
        dest = {(2676,9):0x64459c8,(225,43):0x6445980}[line,column]
        print("location",hex(dest),record.hex(),length,line,column)
        check(record,elf[dest-8192:dest-8192+24])
        row, = command("objdump","-r","-j",label,owner).split("VALUE\n")[1].strip().splitlines()
        idx,typ,string = row.split()
        if not (int(idx,16)==0 and typ=="R_X86_64_64"):
            raise AssertionError()
        ref, = [r.split() for r in command("objdump","-t",owner).splitlines() if r.endswith(" "+string)]
        if not (ref[3]==".rodata.str1.1" and int(ref[4],16)==length+1):
            raise AssertionError()
        off = objects[owner][ref[3]][0]+int(ref[0],16)
        data = owner.read_bytes()[off:off+length+1]
        print(row,hex(relative[dest]),data.hex())
        if not (relative[dest]==0x449d98 and data.endswith(b"hashbrown-0.16.1/src/raw/mod.rs\0")):
            raise AssertionError()
        check(data,elf[relative[dest]:relative[dest]+length+1])
        return dest
    records = command("objdump","-r","-j",name,path).split("VALUE\n")[1].strip().splitlines()
    placed = bytearray(raw)
    offsets = []
    for row in records:
        pos,kind,expr = row.split()
        i = int(pos,16)
        if not (raw[i:i+4]==bytes(4) and (not offsets or offsets[-1]+4<=i)):
            raise AssertionError()
        offsets.append(i)
        sym,add = expr.rsplit("-",1)
        if not (int(add,16)==4):
            raise AssertionError()
        if kind=="R_X86_64_PC32":
            dest = location(sym)
        elif kind=="R_X86_64_PLT32":
            dest, = [v for k,v in direct.items() if k in sym]
        else:
            if not (kind=="R_X86_64_GOTPCREL"):
                raise AssertionError()
            helper, = [v for k,v in got.items() if k in sym]
            dest, = [a for a,v in relative.items() if 0x64df458<=a<0x64ee158 and v==helper]
            print("GOT referent",hex(helper))
        value = dest-base-i-4
        placed[i:i+4] = pack("<i",value)
        print(row,hex(dest),placed[i:i+4].hex())
    diff = [i for i,(a,b) in enumerate(zip(raw,target)) if a!=b]
    print("raw differences",diff)
    print("raw equal",len(raw)-len(diff),"relocations",len(records),"placed",digest(placed))
    if not (len(records)==9):
        raise AssertionError()
    check(placed,target)
    for i in offsets:
        bad = placed.copy()
        bad[i:i+4] = pack("<i",unpack_from("<i",bad,i)[0]+8)
        if not (bad!=target):
            raise AssertionError()
    print("rejected nine shifted destinations")
    return raw,table

a,b = sys.argv[1:]
if not (compare(a)==compare(b)):
    raise AssertionError()
print("two builds, 168/168 placed, 32/32 LSDA, 48/48 location records and 70/70 filename with NUL, no masks")
