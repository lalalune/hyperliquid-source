"""Check complete LRU put object sections and place their ELF relocations."""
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
base, end = 0x24a5e80, 0x24a619c
index = Path("work/index/node-115-fde.tsv").read_text().splitlines()
for start, stop in [(base,end),(0x2a5d0f0,0x2a5d696),(0x2501f70,0x2502130),(0x2502130,0x2502364)]:
    row, = [r for r in index if r.startswith(f"{start:#x}\t{stop:#x}\t")]
    print(row)
target = elf[base-4096:end-4096]
call = elf[0x2a5d328-4096:0x2a5d32d-4096]
print("0x2a5d328",call.hex(),"target",hex(base),digest(target),target.hex())
if not (call[0] == 232 and 0x2a5d32d + unpack_from("<i",call,1)[0] == base):
    raise AssertionError()
relative = {int(a,16):int(b,16) for a,b in re.findall(
    r"^([a-f0-9]+)\s+\S+\s+R_X86_64_RELATIVE\s+([a-f0-9]+)", command("readelf","-rW",node),re.M)}
# Registry helper entries, adjacent peek and the recorded seed link.
got = {"GLOBAL_SEED_STORAGE":0x64ffe90,"hash_bytes_long":0x1770830,
       "panic_const_add_overflow":0x1681da0,"_rjem_malloc":0x6355830,
       "unwrap_failed":0x1680c10,"handle_alloc_error":0x141e251}
direct = {"remove_entry":0x2501f70,"6insert":0x2502130}
locations = {(91,9):0x6431990,(90,9):0x6431978,(2073,29):0x64319a8,(404,54):0x6431418}

def compare(root):
    found = []
    for path in Path(root).glob("target/x86_64-unknown-linux-gnu/release/deps/*bin*lib_hb16*.rcgu.o.rcgu.o"):
        table = command("objdump","-h",path)
        sections = {name:(int(off,16),int(size,16)) for name,size,off in re.findall(
            r"^\s*\d+\s+(\S+)\s+(\w+)\s+\w+\s+\w+\s+(\w+)",table,re.M)}
        for name in sections:
            if name.startswith(".text.") and "capturing_put" in name:
                found.append((path,name,sections))
    (path,name,sections), = found
    obj = path.read_bytes()
    def section(label):
        off,size = sections[label]
        return obj[off:off+size]
    raw = section(name)
    print(path.name,name,len(raw),digest(raw),raw.hex())
    if not (len(raw)==len(target)):
        raise AssertionError()
    records = command("objdump","-r","-j",name,path).split("VALUE\n")[1].strip().splitlines()
    placed = bytearray(raw)
    offsets = []
    for row in records:
        pos,kind,expr = row.split()
        i = int(pos,16)
        sym,add = expr.rsplit("-",1)
        if not (int(add,16)==4 and raw[i:i+4]==bytes(4)):
            raise AssertionError()
        if not (i+4<=len(raw) and (not offsets or i>=offsets[-1]+4)):
            raise AssertionError()
        offsets.append(i)
        if kind=="R_X86_64_PLT32":
            dest, = [v for k,v in direct.items() if k in sym]
        elif kind=="R_X86_64_GOTPCREL":
            helper, = [v for k,v in got.items() if k in sym]
            dest, = [a for a,v in relative.items() if 0x64df458<=a<0x64ee158 and v==helper]
            print("GOT referent",hex(helper))
        else:
            if not (kind=="R_X86_64_PC32"):
                raise AssertionError()
            loc = section(sym if sym.startswith(".") else ".data.rel.ro."+sym)
            dest = locations[unpack_from("<II",loc,16)]
            native = elf[dest-8192:dest-8192+24]
            if not (len(loc)==24 and native[16:]==loc[16:]):
                raise AssertionError()
            src = relative[dest]
            suffix = b"/lru/src/lib.rs" if dest==0x6431418 else b"/hashbrown-0.16.1/src/raw/mod.rs"
            if not (elf[src:src+unpack_from("<Q",native,8)[0]].endswith(suffix)):
                raise AssertionError()
            print("location source/native",loc.hex(),native.hex(),hex(src),suffix.decode())
        placed[i:i+4] = pack("<i",dest-base-i-4)
        print(row,hex(dest),placed[i:i+4].hex())
    diff = [i for i,(a,b) in enumerate(zip(raw,target)) if a!=b]
    print("raw differences",diff)
    print("raw equal",len(raw)-len(diff),"relocations",len(records),"placed",digest(placed))
    if not (len(records)==14 and placed==target):
        raise AssertionError()
    for i in offsets:
        wrong = placed.copy()
        wrong[i:i+4] = pack("<i",unpack_from("<i",wrong,i)[0]+8)
        if not (wrong!=target):
            raise AssertionError()
    for i in range(len(raw)):
        wrong = placed.copy()
        wrong[i]^=1
        if not (wrong!=target):
            raise AssertionError()
    print("rejected 14 destination shifts and 796 byte mutations")
    return raw

a,b = sys.argv[1:]
if not (compare(a)==compare(b)):
    raise AssertionError()
print("two builds identical, 796/796 placed, no masks")
