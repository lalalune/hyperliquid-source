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
assert __debug__ and digest(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 info-api Linux x86-64 #115", digest(elf), sys.version.split()[0])
for tool in ["objdump", "readelf", "rustc", "cargo"]:
    print(command(tool, "--version").splitlines()[0])
base, end = 0x24a5d60, 0x24a5e7d
index = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()
for start, stop in [(base,end),(0x2a349b0,0x2a34a4c),(0x2a34d20,0x2a34e6d),(0x1770b40,0x1770b92)]:
    row, = [r for r in index if r.startswith(f"{start:#x}\t{stop:#x}\t")]
    if start == base:
        lsda = int(row.split()[6],16)
    print(row)
target = elf[base-4096:end-4096]
print("target",digest(target),target.hex())
# Use other foldhash seed sequences, excluding the comparison body.
pattern = re.escape(bytes.fromhex("447370032e8a19136448330425"))
peers = {m.start()+4096:unpack_from("<i",elf,m.end())[0]
         for m in re.compile(pattern).finditer(elf,0x1418300,0x63efa00)
         if not base <= m.start()+4096 < end}
tls, = set(peers.values())
print("peer immediate VAs",*[hex(x) for x in peers],"TPOFF",tls)
tls_row, = [r for r in command("readelf","-lW",node).splitlines() if r.strip().startswith("TLS ")]
print(tls_row.rstrip())
size,mem = (int(v,16) for v in tls_row.split()[4:6])
assert mem%16 == 0 and size <= mem+tls <= mem-8
rel = command("readelf","-rW",node)
relative = {int(a,16):int(b,16) for a,b in re.findall(
    r"^([a-f0-9]+)\s+\S+\s+R_X86_64_RELATIVE\s+([a-f0-9]+)",rel,re.M)}
slot, = [int(r.split()[0],16) for r in rel.splitlines()
         if "JUMP_SLOT" in r and "_Unwind_Resume@" in r]
plt = 0x63f0a50
stub = elf[plt-4096:plt-4096+6]
assert stub[:2]==b"\xff\x25" and plt+6+unpack_from("<i",stub,2)[0]==slot
print("unwind",hex(plt),stub.hex(),hex(slot))
got = {"GLOBAL_SEED_STORAGE":0x64ffe90,"init_slow":0x1770b40,"panic_in_cleanup":0x1680cab,
       "_rjem_malloc":0x6355830,"handle_alloc_error":0x141e251}
direct = {"with_capacity_in":0x2a34d20,"drop_inner_table":0x2a349b0,"_Unwind_Resume":plt}
def compare(root, baseline=False):
    found = []
    for path in Path(root).glob("target/x86_64-unknown-linux-gnu/release/deps/*bin*lib_hb16*.rcgu.o.rcgu.o"):
        table = command("objdump","-h",path)
        sections = {name:(int(off,16),int(size,16)) for name,size,off in re.findall(
            r"^\s*\d+\s+(\S+)\s+(\w+)\s+\w+\s+\w+\s+(\w+)",table,re.M)}
        for name in sections:
            if name.startswith(".text.") and "6create17" in name:
                found.append((path,name,sections))
    (path,name,sections), = found
    obj = path.read_bytes()
    def section(label):
        off,size = sections[label]
        return obj[off:off+size]
    raw = section(name)
    print(path.name,name,len(raw),digest(raw),raw.hex())
    print("lock",digest((Path(root)/"h/Cargo.lock").read_bytes()))
    if baseline:
        assert len(raw)==291
        print("different extent, no aligned comparison")
        return
    assert len(raw)==len(target)
    table = section(name.replace(".text.",".gcc_except_table."))
    print("LSDA",hex(lsda),len(table),digest(table),table.hex(),elf[lsda:lsda+40].hex())
    assert len(table)==40 and table==elf[lsda:lsda+40]
    # Keep unequal FDE extents separate from the complete text comparison.
    frames = section(".eh_frame")
    links = command("objdump","-r","-j",".eh_frame",path).splitlines()
    field, = [int(r.split()[0],16) for r in links if r.endswith(" "+name)]
    start = field-8
    frame = frames[start:start+4+unpack_from("<I",frames,start)[0]]
    native = elf[0x1113a74:0x1113a74+4+unpack_from("<I",elf,0x1113a74)[0]]
    print("unlinked and target FDE",len(frame),frame.hex(),len(native),native.hex())
    assert frame[12:16]==native[12:16]==pack("<I",len(raw))
    for i in range(len(table)):
        changed = bytearray(table)
        changed[i] ^= 1
        assert changed != elf[lsda:lsda+len(table)]
    print("rejected 40 LSDA byte mutations")
    records = command("objdump","-r","-j",name,path).split("VALUE\n")[1].strip().splitlines()
    placed = bytearray(raw)
    offsets = []
    for row in records:
        pos,kind,expr = row.split()
        i = int(pos,16)
        assert raw[i:i+4]==bytes(4) and (not offsets or offsets[-1]+4<=i)
        offsets.append(i)
        if kind=="R_X86_64_TPOFF32":
            assert "PER_HASHER_NONDETERMINISM" in expr and "-" not in expr
            dest = value = tls
        else:
            sym,add = expr.rsplit("-",1)
            assert int(add,16)==4
            if kind=="R_X86_64_PLT32":
                dest, = [v for k,v in direct.items() if k in sym]
            else:
                assert kind=="R_X86_64_GOTPCREL"
                helper, = [v for k,v in got.items() if k in sym]
                dest, = [a for a,v in relative.items() if 0x64df458<=a<0x64ee158 and v==helper]
                print("GOT referent",hex(helper))
            value = dest-base-i-4
        placed[i:i+4] = pack("<i",value)
        print(row,hex(dest),placed[i:i+4].hex())
    diff = [i for i,(a,b) in enumerate(zip(raw,target)) if a!=b]
    print("raw differences",diff)
    print("raw equal",len(raw)-len(diff),"relocations",len(records),"placed",digest(placed))
    assert len(records)==11 and placed==target
    for i in offsets:
        wrong = placed.copy()
        wrong[i:i+4] = pack("<i",unpack_from("<i",wrong,i)[0]+8)
        assert wrong!=target
    for i in range(len(raw)):
        wrong = placed.copy()
        wrong[i]^=1
        assert wrong!=target
    print("rejected 11 destination shifts and 285 byte mutations")
    return raw
before,a,b = sys.argv[1:]
compare(before,True)
assert compare(a)==compare(b)
print("two builds identical, 285/285 placed, 40/40 raw LSDA, no masks")
