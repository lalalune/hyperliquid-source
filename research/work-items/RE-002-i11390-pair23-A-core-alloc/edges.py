"""Direct #115 xrefs and object-defined helper comparisons for #11390."""
from bisect import bisect_right
from pathlib import Path
from collections import defaultdict
from families import Node,digest,compare,HERE,SHA,MD,registry,X86_OP_IMM
from compare_bodies import VP,PAIRS,QUEUE,relocations,ELFFile
import argparse
import struct
import json

def objects(paths):
    symbols=defaultdict(list)
    for path in sorted(paths):
        with path.open("rb") as f:
            obj=ELFFile(f)
            for s in obj.get_section_by_name(".symtab").iter_symbols():
                if s["st_info"]["type"]!="STT_FUNC" or not s["st_size"]:
                    continue
                sec=obj.get_section(s["st_shndx"])
                if not sec.name.startswith(".text.") or sec.data_size!=s["st_size"] or s["st_value"]!=0:
                    continue
                rel=list(relocations(obj,sec.name)) if obj.get_section_by_name(".rela"+sec.name) else []
                symbols[s.name].append((sec.data(),rel))
    return symbols

def build(root):
    rows=json.loads((HERE/"records.json").read_bytes())["records"]
    group={
        "http": objects((root/"http-a/dns1").glob("*.o")),
        "loader": objects((root/"paired-a").glob("probe.probe.*.rcgu.o")),
        "queue": objects((root/"queue-a").glob("channels.channels.*.rcgu.o")),
    }
    children={}
    for row in rows:
        a=row["start"]
        scope=group["http" if a in VP else "queue" if a==QUEUE else "loader"]
        for rel,edge in zip(row["relocations"],row["bindings"],strict=True):
            b=edge["destination"]
            if rel["kind"]!=4 or b==0x63f0a50:
                continue
            name=rel["symbol"].removeprefix(".text.")
            if len(scope[name])!=1:
                raise ValueError(name,len(scope[name]))
            (code,refs),=scope[name]
            info=dict(symbol=name,object=code.hex(),relocations=refs)
            assert children.setdefault(hex(b),info)==info
    return children

def caller_sites(node,addresses):
    base,off,size=node.secs[".text"]
    starts=sorted(node.frames)
    result=[]
    i=off
    while True:
        i=node.data.find(b"\xe8",i,off+size-4)
        if i<0: break
        pc=base+i-off
        dest=pc+5+struct.unpack_from("<i",node.data,i+1)[0]
        i+=1
        if dest not in addresses:
            continue
        parent=starts[bisect_right(starts,pc)-1]
        if pc+5>node.frames[parent]["end"]:
            continue
        instructions=list(MD.disasm_lite(node.read(parent,pc+5-parent),parent))
        if not instructions or instructions[-1]!=(pc,5,"call",hex(dest)):
            continue
        result.append(dict(caller=parent,site=pc,target=dest,instructions=instructions[-5:]))
    return result

def analyze(children):
    node=Node()
    details={}
    for b,entry in children.items():
        va=int(b,16)
        code=bytes.fromhex(entry["object"])
        target=node.body(va)
        x=dict(target_sha256=digest(target),object_sha256=digest(code),target_length=len(target),object_length=len(code))
        if len(code)==len(target):
            x["comparison"]=compare(code,target,entry["relocations"])
        assert x["comparison"]["relocation_qualified"]
        details[b]=x
        print("Local destination",b,len(target),len(code),
              x.get("comparison",{}).get("relocation_qualified","extent mismatch"))
    mixed=[0x28aa370,0x28ab0a0,0x5373e40,0x5374b70,0x4e41510,0x26707f0,0x364fda0,0x55ea030]
    nested=[0x1d07d00,0x1d41540,0x4cb8a60,0x4d140c0]
    group={*mixed,*PAIRS,QUEUE,*nested,0x144dd50}
    sites=caller_sites(node,group)
    calls={}
    wanted={s["caller"] for s in sites}
    wanted.update(group)
    wanted.update(int(b,16) for b in children)
    for a in sorted(group):
        direct=[]
        for i in MD.disasm(node.body(a),a):
            if i.mnemonic=="call" and i.operands[0].type==X86_OP_IMM:
                target=i.operands[0].imm
                direct.append((i.address,target))
                wanted.add(target)
        calls[hex(a)]=direct
        print("Calls",hex(a),len(direct),"incoming",[(hex(s["site"]),hex(s["caller"])) for s in sites if s["target"]==a])
    for a in mixed[:4]:
        assert any(b==0x36c7f70 for _,b in calls[hex(a)])
    for a in PAIRS:
        assert any(s["target"]==a for s in sites)
    owners={}
    for w in registry():
        a=w["start"]
        if a in wanted and a in node.frames and w["end"]==node.frames[a]["end"]:
            owners[hex(a)]=[w["id"],w.get("dependency") or w["component"]]
    return dict(target_sha256=SHA,object_helpers=children,results=details,incoming=sites,
                direct_calls=calls,registrations=owners)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--build",type=Path)
    p.add_argument("--write",action="store_true")
    args=p.parse_args()
    assert __debug__ and (not args.write or args.build)
    out=HERE/"edges.json"
    children=build(args.build) if args.build else json.loads(out.read_bytes())["object_helpers"]
    data=(json.dumps(analyze(children),sort_keys=True,separators=(",",":"))+"\n").encode()
    if args.write:
        out.write_bytes(data)
    else:
        assert data==out.read_bytes()
