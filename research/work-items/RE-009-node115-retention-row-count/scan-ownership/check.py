"""Bind the accepted-row allocation to its actual scan call site."""
import json
from pathlib import Path
import sys
import capstone

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parents[1] / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha

im = load_image()
slots = im.relative()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print(SHA256, sys.version.split()[0], capstone.__version__)
require(im.exact_fde(0x4468e30)==(0x4468e30,0x44699c0) and
        im.exact_fde(0x38c51f0)==(0x38c51f0,0x38c56e4), "caller boundaries")
require(relative(im,0x38c5217,b'\xe8')==0x4468e30 and
        relative(im,0x38c529f,b'\xe8')==0x3d5dab0, "scan to collector")
require(relative(im,0x4469389,b'\xff\x15')==0x64e5fa0 and slots[0x64e5fa0]==0x43bbe20,
        "accepted rows")
require(slots[0x64df480]==0x6355830 and import_name(im,0x64df508)=="memcpy" and
        slots[0x64df498]==0x141e264, "allocator slots")
for lo,hi in [(0x446932b,0x4469394),(0x44690d5,0x44690fc),(0x4469463,0x4469495),
              (0x38c5217,0x38c52b0),(0x38c55ce,0x38c5606),(0x38c564c,0x38c5668)]:
    ins=list(md.disasm(at(im,lo,hi-lo),lo))
    require(sum(i.size for i in ins)==hi-lo,"decode")
    for i in ins:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')

a=0x43bbe20
sizes={a:100}
refs={a:{54:(4,"finish_grow",0x43bd550,0x43bd550),96:(9,"handle_error",0x64df498,0x141e264)}}
def scan_grow(path):
    obj=Object(path.read_bytes())
    (scan,)=[s for s in obj.functions if '4scan17' in s]
    (edge,)=[e for e in obj.edges(scan) if '8grow_one17' in e[3][0]]
    off,k,d,(name,sec,p)=edge
    require((k,d,p)==(9,-4,0),"scan grow reference")
    print(scan,hex(off),name)
    return name,obj.functions[sec][1],list(obj.edges(sec))

def extract(folder):
    (plain,)=folder.glob("release/deps/node115_checkpoint_discovery*.o")
    _,short,_=scan_grow(plain)
    require(len(short)==94,"single layout control")
    print("baseline",len(short),short.hex())
    name,b,edges=scan_grow(folder/"probe.o")
    fields=[]
    for o,k,d,(n,_,p) in edges:
        kind,key,addr,to=refs[a][o]
        require((k,d,p)==(kind,-4,0) and key in n,"operand")
        fields.append(dict(offset=o,width=4,kind=k,addend=d,symbol=n,reference=hex(addr),destination=hex(to)))
    require(len(b)==100 and [f["offset"] for f in fields]==[54,96],"extent")
    return {a:(name,b,fields)}
w = Path(sys.argv[1])
first = extract(w/"a")
require(first==extract(w/"b"),"build drift")
blob = b''
records = []
for a,(name,body,fields) in first.items():
    size = sizes[a]
    require(im.exact_fde(a)==(a,a+size), "target FDE")
    t = at(im,a,size)
    result = compare(body,t,fields)
    require(result["relocation_qualified"], "non-fields")
    mask = {i for off in refs[a] for i in range(off,off+4)}

    def valid(data):
        return len(data)==size and all(i in mask or x==y for i,(x,y) in enumerate(zip(data,body))) and all(
            a+o+4+int.from_bytes(data[o:o+4],"little",signed=True)==dest for o,(_,_,dest,_) in refs[a].items())

    require(valid(t) and not valid(t[:-1]), "operand binding")
    for j in range(size):
        bad = bytearray(t)
        bad[j] ^= 1
        require(not valid(bad), "mutation")
    print(hex(a),sha(t),result,"rejected",size,"mutations and truncation")
    ins = list(md.disasm(t,a))
    require(sum(i.size for i in ins)==size,"decode")
    for i in ins:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    records.append(dict(target_sha256=SHA256,address=hex(a),size=size,target_body_sha256=sha(t),
                        source="compiler.hex",offset=len(blob),source_length=size,source_sha256=sha(body),
                        dependency="rust-alloc",label=name,raw_match=body==t,fields=fields,comparison=result))
    blob += body
for file,text in [("compiler.hex",blob.hex()),("records.json",json.dumps(records,indent=2))]:
    if "--record" in sys.argv:
        (q/file).write_text(text+"\n", encoding="utf-8")
    require((q/file).read_text(encoding="utf-8")==text+"\n", "record drift")
