"""Follow the retention rlib through stable drift and both partition paths."""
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
drift, quick = 0x3e3f6f0, 0x42edcb0
pivot, small = 0x435f050, 0x43906e0
require(relative(im,0x38c565a,b'\xff\x15')==0x64e9268 and slots[0x64e9268]==0x36f2690
        and relative(im,0x36f2758,b'\xe8')==drift, "native count route")
require(import_name(im,0x64df508)=="memcpy", "copy import")
# Registered rust-core FDE digests at d20efd033.
for start,length,digest in [(0x16817e0,200,"002f50151d50c9884dc671db9023071d4db87bb150a52d4b510e653c39a293ba"),
                            (0x1680e80,44,"28fc3434a04bb9e49d5a0164306a5c31abf6bce26425d99d27031ac1c9beb2e3")]:
    require(im.exact_fde(start)==(start,start+length) and sha(at(im,start,length))==digest,"panic FDE")
leaves = json.loads((q.parent/"large-sort-leaves/records.json").read_text(encoding="utf-8"))
sizes = {drift:1630, quick:1289}
copy = (9,"memcpy",0x64df508,"memcpy")
recur = (9,"9quicksort9",0x64e9d80,quick)
refs = {
    drift:{373:recur,882:copy,1090:recur,1194:recur,1287:copy,1608:recur},
    quick:{188:(4,"median3_rec",pivot,pivot),454:copy,714:recur,911:copy,
           1177:(4,"5drift4sort",drift,drift),1206:(4,"small_sort_general",small,small),
           1245:(2,".rodata",0x7c95f1,"mid > len"),1252:(2,".data.rel.ro",0x64840d0,"77:31"),
           1263:(9,"panic_fmt",0x64df6b8,0x1680e80),1270:(2,".data.rel.ro",0x64840e8,"71:23"),
           1285:(9,"slice_index_fail",0x64df570,0x16817e0)}
}

def check_data(obj,sec,addr,role):
    data = obj.data[sec]
    require(data == at(im,addr,len(data)), "literal bytes")
    if role=="mid > len":
        require(data==role.encode(), "panic string")
        return
    (o,k,d,(_,path,p)), = obj.edges(sec)
    raw = obj.data[path]
    require((o,k,d,p)==(0,1,0,0) and len(data)==24 and slots[addr]==0x440d59, "path relocation")
    require(raw==at(im,slots[addr],len(raw)) and raw.endswith(b"/stable/quicksort.rs\0"), "source file")
    require(int.from_bytes(data[8:16],"little")==len(raw)-1 and
            [int.from_bytes(data[i:i+4],"little") for i in (16,20)]==list(map(int,role.split(":"))), "Location")
    print(hex(addr),data.hex(),hex(slots[addr]),raw[:-1].decode(),role)

def extract(folder):
    funcs = {}
    for f in sorted(folder.glob("bin.probe.probe.*.o")):
        obj = Object(f.read_bytes())
        for sec,(name,body,_) in obj.functions.items():
            funcs[name] = body,dict((o,(k,d,n,s,p)) for o,k,d,(n,s,p) in obj.edges(sec)),obj

    def follow(name,off):
        k,d,n,_,p = funcs[name][1][off]
        require(k in (4,9) and d==-4 and p==0, "compiler call")
        return n.removeprefix(".text.")

    removal = follow("tail",1)
    main = follow(removal,154)
    require(removal.endswith("checkpoint_removal_paths") and "driftsort_main" in main, "Rust entry")
    names = {drift:follow(main,201)}
    names[quick] = follow(names[drift],373)
    for r,off in zip(leaves,(188,1206),strict=True):
        a = int(r["address"],16)
        names[a] = follow(names[quick],off)
        code,edges,_ = funcs[names[a]]
        require(sha(code)==r["source_sha256"] and sha(at(im,a,len(code)))==r["target_body_sha256"],"leaf identity")
        require(sorted(edges)==[f["offset"] for f in r["fields"]], "leaf field set")
        for f in r["fields"]:
            k,d,n,_,p = edges[f["offset"]]
            require((k,d,p)==(f["kind"],-4,0) and
                    (n==names[a] if a==pivot else n==f["symbol"]), "leaf edge")
    out = {}
    for a,size in sizes.items():
        name = names[a]
        b,edges,obj = funcs[name]
        require(len(b)==size and sorted(edges)==list(refs[a]), "extent or field set")
        fields = []
        for o,(kind,key,addr,to) in refs[a].items():
            k,d,n,sec,p = edges[o]
            require((k,d,p)==(kind,-4,0) and key in n, "field identity")
            if to in names:
                require(n.removeprefix(".text.")==names[to], "internal call")
            if k==2:
                check_data(obj,sec,addr,to)
            if k==9 and isinstance(to,int):
                require(slots[addr]==to, "slot")
            fields.append(dict(offset=o,width=4,kind=k,addend=d,symbol=n,reference=hex(addr),
                               destination=hex(to) if isinstance(to,int) else to))
        out[a] = name,b,fields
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
                        dependency="rust-core",label=name,raw_match=body==t,fields=fields,comparison=result))
    blob += body
for file,text in [("compiler.hex",blob.hex()),("records.json",json.dumps(records,indent=2))]:
    if "--record" in sys.argv:
        (q/file).write_text(text+"\n", encoding="utf-8")
    require((q/file).read_text(encoding="utf-8")==text+"\n", "record drift")
