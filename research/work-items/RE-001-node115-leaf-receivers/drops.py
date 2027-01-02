"""RE-001 #3929. Trace the drop slots in both ABCI leaf descriptor cohorts."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import struct
import sys

BASE = Path("research/work-items")
sys.path.insert(0, str(BASE/"RE-001-node115-driver-timing/observer"))
from compare115 import c, timer, compare

HERE = Path(__file__).resolve().parent
# Receiver => body, vector-cleanup, child transaction. Direct calls in both paths.
BLOCKS = {
    0x29ed650: (0x29e67d0, 0x29f26d0, 0x23001a0),
    0x4534290: (0x452f820, 0x4536010, 0x3d85960),
    0x5635980: (0x562b310, 0x563fcd0, 0x5b11010),
}
TAGS = dict(block="owned..Block", envelope="135drop_in_place", text="alloc..string..String",
            payload="alloy_primitives..bytes_..Bytes", body="block..BlockBody", headers="header..Header")
NAMES = dict(record="block", variant="envelope", text="text", label="payload")
SLOTS = {"_rjem_sdallocx": (0x64df4a0, 0x635de30), "panic_fmt": (0x64df6b8, 0x1680e80),
         "panic_in_cleanup": (0x64df4c0, 0x1680cab)}
PLT = 0x63f0a50
TABLE, MESSAGE, LOCATION = 0x7bd05c, 0x7bd823, 0x6479d78
MSG = b"internal error: entered unreachable code: invalid Once state"
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/sync/once/futex.rs"


def check(root):
    if not (__debug__):
        raise AssertionError()
    img=c.Image(c.TARGET.read_bytes())
    if not (c.sha(img.data)==c.SHA):
        raise AssertionError()
    print("node 115",c.SHA)
    ends=dict(c.load_fdes(img.data))
    node=c.load(c.TARGET)
    native=timer.imports(node)
    timer.plt(node,PLT,native)
    obj=c.load(next(root.glob("owned.owned.*.0.rcgu.o")))
    link=c.load(root/"libowned.so")
    imports=timer.imports(link)
    rel={r["r_offset"]:r["r_addend"] for r in link.get_section_by_name(".rela.dyn").iter_relocations()
         if r["r_info_type"]==8}
    def read(a,n):
        return c.read(img,a,n)
    def fetch(a,n):
        return timer.fetch(link,a,n)
    funcs={(v.name,v["st_size"]):v["st_value"] for v in link.get_section_by_name(".symtab").iter_symbols()
           if v["st_info"]["type"]=="STT_FUNC" and v["st_size"]}
    def linked(name):
        (pc,n),=[(p,size) for (s,size),p in funcs.items() if s==name]
        return pc,n
    parts={}
    for key,tag in TAGS.items():
        sym,=[s for s in obj.get_section_by_name(".symtab").iter_symbols() if s["st_size"]
              and s["st_info"]["type"]=="STT_FUNC" and "drop_in_place" in s.name and tag in s.name]
        sec=obj.get_section(sym["st_shndx"])
        if not (sym["st_value"]==0 and sym["st_size"]==sec.data_size and sec.name==".text."+sym.name):
            raise AssertionError()
        parts[key]=(sym.name,sec,funcs[sym.name,sec.data_size])
    # Follow the actual metadata-producing LEA, data relocation and linked pointer.
    headers={}
    for key in NAMES.values():
        sym,sec,pc=parts[key]
        outer=obj.get_section_by_name(".text."+key)
        start,n=linked(key)
        if not (n==outer.data_size):
            raise AssertionError()
        (o,k,ad,d),=c.raw(obj,outer)["fields"]
        if not ((o,k,ad)==(6,2,-4) and outer.data()[3:6]==b'\x48\x8d\x15'):
            raise AssertionError()
        header=obj.get_section_by_name(d)
        if not (c.raw(obj,header)["fields"]==[[0,1,0,sym]]):
            raise AssertionError()
        slot=c.dest(fetch(start,n),start,o)
        if not (rel[slot]==pc and header.data()==fetch(slot,24)):
            raise AssertionError()
        headers[key]=dict(address=slot,raw=header.data().hex(),pointer=pc,section=d)
    desc={}
    cases={}
    for packet in ("abci-leaf-forwarders","leaf-receivers"):
        doc=json.loads((BASE/f"RE-001-node115-{packet}/census.json").read_bytes())
        if not (doc["target_sha256"]==c.SHA):
            raise AssertionError()
        for d,r in doc["descriptors"].items():
            if not r["drop"]:
                continue
            a=int(d,16)
            name=NAMES[r["model"]]
            drop=int(r["drop"],16)
            if not (img.relative[a]==drop):
                raise AssertionError()
            if not (read(a,24).hex()==r["header"]==headers[name]["raw"]):
                raise AssertionError()
            if not (img.relative[a+24]==int(r["visit"],16) and img.relative[a+32]==int(r["fresh"],16)):
                raise AssertionError()
            if not (all(headers[other]["raw"]!=r["header"] for other in headers if other!=name)):
                raise AssertionError()
            if not (cases.setdefault(drop,name)==name):
                raise AssertionError()
            if not (d not in desc):
                raise AssertionError()
            desc[d]=dict(r,probe=name)
    if not ({a for a,k in cases.items() if k=="block"}==BLOCKS.keys()):
        raise AssertionError()
    if not (len(desc)==61 and len(cases)==20 and cases[0x3d59810]=="envelope"):
        raise AssertionError()
    if not (parts["text"][1].data()!=parts["payload"][1].data()):
        raise AssertionError()
    children={}
    for block,(body,vector,tx) in BLOCKS.items():
        cases[body]="body"
        cases[vector]="headers"
        children[block]={44:body,62:body}
        children[body]={49:tx,353:tx,393:vector}
    frames={r["start"]:r for r in c.eh_frame_records(img.data)[1] if r["start"] in cases}
    results={}
    count=Counter()
    print("descriptor counts",sorted(Counter(r["probe"] for r in desc.values()).items()))
    switch={}
    for a,role in sorted(cases.items()):
        sym,sec,pc=parts[role]
        n=sec.data_size
        if not (ends[a]==a+n):
            raise AssertionError()
        t,b,y=read(a,n),sec.data(),fetch(pc,n)
        masks=[]
        gaps=[]
        for o,k,ad,s in c.raw(obj,sec)["fields"]:
            if not (ad==-4 and b[o:o+4]==bytes(4)):
                raise AssertionError()
            d,x=c.dest(t,a,o),c.dest(y,pc,o)
            if o in children.get(a,{}):
                if not (k==4 and d==children[a][o]):
                    raise AssertionError()
                if d in cases:
                    name,_,expected=parts[cases[d]]
                    if not (s==name and x==expected):
                        raise AssertionError()
                else:
                    if not ("EthereumTxEnvelope" in s and linked(s)==(x,1052)):
                        raise AssertionError()
                    if not (ends[d]-d in (330,748) and x!=parts["envelope"][2]):
                        raise AssertionError()
                    gaps.append((o,d,ends[d]-d,x,1052))
            elif s=="_Unwind_Resume":
                if not (k==4 and d==PLT):
                    raise AssertionError()
                timer.plt(link,x,imports)
            elif k==9:
                tag,=[tag for tag in SLOTS if tag in s]
                if not ((d,img.relative[d])==SLOTS[tag] and rel[x]==linked(s)[0]):
                    raise AssertionError()
            elif d==TABLE:
                if not (k==2 and role=="envelope"):
                    raise AssertionError()
                table=obj.get_section_by_name(s)
                if not (table.data()==bytes(16)):
                    raise AssertionError()
                offsets=[]
                for i,(at,kind,add,target) in enumerate(c.raw(obj,table)["fields"]):
                    if not ((at,kind,target)==(4*i,2,sym)):
                        raise AssertionError()
                    offsets.append(add-at)
                if not (offsets==[40,412,82,237]):
                    raise AssertionError()
                for v,origin,get in ((d,a,read),(x,pc,fetch)):
                    if not ([v+i-origin for i in struct.unpack("<4i",get(v,16))]==offsets):
                        raise AssertionError()
                switch=dict(node=d,linked=x,offsets=offsets,node_bytes=read(d,16).hex(),
                            linked_bytes=fetch(x,16).hex(),fields=c.raw(obj,table)["fields"])
            elif d==MESSAGE:
                if not (k==2 and fetch(x,len(MSG))==read(d,len(MSG))==MSG):
                    raise AssertionError()
            else:
                if not (d==LOCATION and k==2):
                    raise AssertionError()
                if not (fetch(x,24)==read(d,24)==struct.pack("<QQII",0,len(PATH),91,18)):
                    raise AssertionError()
                if not (fetch(rel[x],86)==read(img.relative[d],86)==PATH):
                    raise AssertionError()
            masks.append(dict(offset=o,kind=k,addend=ad,width=4,node=d,linked=x,symbol=s))
        if not (set(children.get(a,{}))<={v["offset"] for v in masks}):
            raise AssertionError()
        metrics=compare(b,t,masks)
        if not (metrics["relocation_qualified"] and compare(b,y,masks)["relocation_qualified"]):
            raise AssertionError()
        fixed=set(range(n))-{v["offset"]+j for v in masks for j in range(4)}
        def valid(z):
            return len(z)==n and all(z[i]==b[i] for i in fixed) and all(
                c.dest(z,a,m["offset"])==m["node"] for m in masks)
        if not (valid(t) and not valid(t[:-1]) and not valid(t+b'\0')):
            raise AssertionError()
        if not (all(not valid(t[:i]+bytes([q^1])+t[i+1:]) for i,q in enumerate(t))):
            raise AssertionError()
        if role=="block":
            for twin,(other,_,_) in BLOCKS.items():
                if twin!=a:
                    for o in (44,62):
                        if not (not valid(t[:o]+struct.pack("<i",other-a-o-4)+t[o+4:])):
                            raise AssertionError()
        unwind=c.unwind(img,obj,sec,frames[a])
        stats=dict(size=n,raw=metrics['raw_equal_bytes'],linked_raw=sum(j==l for j,l in zip(t,y)),
                   fixed=len(fixed),fields=len(masks),lsda=len(unwind['lsda_hex'])//2)
        count.update(stats)
        print(hex(a),role,*stats.values(),unwind["same_fixed"])
        results[hex(a)]=dict(role=role,symbol=sym,end=ends[a],pc=pc,target=t.hex(),linked=y.hex(),
                            source=b.hex(),fields=masks,metrics=metrics,gaps=gaps,unwind=unwind)
    if not (switch and sum(len(r["gaps"]) for r in results.values())==6):
        raise AssertionError()
    print(len(results),dict(count))
    return dict(target=c.SHA,descriptors=desc,headers=headers,matched=results,switch=switch)


if __name__=="__main__":
    report=check(Path(sys.argv[1]))
    data=json.dumps(report,sort_keys=True,indent=2)+"\n"
    path=HERE/"drops.json"
    if "--write" in sys.argv:
        path.write_text(data)
    if not (path.read_text()==data):
        raise AssertionError()
