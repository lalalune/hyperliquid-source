"""Follow the ThinLTO checkpoint scan into the shared layout helper."""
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
grow = 0x43bbe20
finish = 0x43bd550
sizes = {grow:100,finish:233}
refs = {
    grow:{54:(4,"finish_grow",finish,finish),96:(9,"handle_error",0x64df498,0x141e264)},
    finish:{111:(9,"_rjem_rallocx",0x64df580,0x635a790),
            125:(9,"_rjem_realloc",0x64df588,0x635a7a0),
            168:(9,"_rjem_mallocx",0x64df590,0x63577f0),
            179:(9,"_rjem_malloc",0x64df480,0x6355830)}
}
require(im.exact_fde(0x4468e30)==(0x4468e30,0x44699c0) and
        slots[relative(im,0x4469389,b'\xff\x15')]==grow,"native scan")
require(relative(im,0x43bbe55,b'\xe8')==finish,"native growth")
for off,(_,name,slot,addr) in refs[finish].items():
    require(slots[slot]==addr and relative(im,finish+off-2,b'\xff\x15')==slot,"allocator binding")
    start,end=im.exact_fde(addr)
    require(start==addr,"allocator FDE")
    print(name,hex(slot),hex(start),hex(end),sha(at(im,start,end-start)))

def extract(folder):
    (path,)=folder.glob("main.main.*.o")
    obj=Object(path.read_bytes())
    (scan,)=[s for s in obj.functions if '9discovery4scan17' in s]
    (edge,)=[e for e in obj.edges(scan) if '8grow_one17' in e[3][0]]
    off,k,d,(name,sec,p)=edge
    require((k,d,p)==(4,-4,0) and name==sec,"scan call")
    print(scan,hex(off),name)
    names={grow:sec}
    out={}
    for a,size in sizes.items():
        sec=names[a]
        label,b,_=obj.functions[sec]
        require(len(b)==size,"size")
        if a==grow:
            require(b==bytes.fromhex((q.parent/"scan-ownership/compiler.hex").read_text(encoding="utf-8")),"prior caller")
        fields=[]
        for o,k,d,(n,s,p) in obj.edges(sec):
            kind,key,addr,to=refs[a][o]
            require((k,d,p)==(kind,-4,0),"operand")
            if k==4:
                require(n==s and key in n,"local helper")
                names[to]=s
            else:
                require((n==key if a==finish else n.endswith(key)) and slots[addr]==to,"GOT")
            fields.append(dict(offset=o,width=4,kind=k,addend=d,symbol=n,reference=hex(addr),destination=hex(to)))
        require([f["offset"] for f in fields]==list(refs[a]),"fields")
        out[a]=label,b,fields
    return out

w = Path(sys.argv[1])
first = extract(w/"first")
require(first==extract(w/"second"),"build drift")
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
