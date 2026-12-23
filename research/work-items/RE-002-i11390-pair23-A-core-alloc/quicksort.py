"""Locate the historical stable quicksort leads by exact binary source path and decoded xrefs."""
from bisect import bisect_right
from collections import defaultdict, Counter
from pathlib import Path
import json
import struct
import sys
from families import MD,Node,HERE,SHA,registry,snapshot,digest

def run():
    node=Node()
    text,off,size=node.secs[".text"]
    ro,_,ro_size=node.secs[".rodata"]
    relro,_,relro_size=node.secs[".data.rel.ro"]
    starts=sorted(node.frames)
    loc={}
    for slot,addr in node.slots.items():
        if not (ro <= addr < ro+ro_size and relro <= slot <= relro+relro_size-24):
            continue
        n,line,col=struct.unpack("<QII",node.read(slot+8,16,".data.rel.ro"))
        if n<42 or n>256 or addr+n>ro+ro_size:
            continue
        name=node.read(addr,n,".rodata")
        if name.endswith(b"library/core/src/slice/sort/stable/quicksort.rs"):
            loc[slot]=[addr,name.decode(),line,col]
    assert loc
    found=defaultdict(list)
    for prefix in (b"\x48\x8d",b"\x4c\x8d"):
        i=off
        while True:
            i=node.data.find(prefix,i,off+size-6)
            if i<0:break
            va=i-off+text
            slot=va+7+struct.unpack_from("<i",node.data,i+3)[0]
            i+=1
            if slot not in loc:continue
            a=starts[bisect_right(starts,va)-1]
            if va+7>node.frames[a]["end"]: continue
            instructions=list(MD.disasm_lite(node.read(a,va+7-a),a))
            if not instructions: continue
            pc,n,mnemonic,op=instructions[-1]
            if (pc,n,mnemonic)==(va,7,"lea") and "rip" in op:
                found[a].append([va,slot,op])
    assert {0x42fedf0,0x4256050,0x42db960,0x4e6b610}.issubset(found)
    table=Path("research/work-items/RE-002-node115-core-std-evidence-inventory/open.tsv")
    old=[l.split("\t") for l in table.read_text().splitlines() if l.startswith("core\t")]
    wanted=set(found)|{int(r[1],16) for r in old}
    reg={w["start"]:w for w in registry() if w["start"] in wanted and w["end"]==node.frames[w["start"]]["end"]}
    rows={hex(a):dict(frame=node.frames[a],target_sha256=digest(node.body(a)),xrefs=sites,
                      registration=snapshot(reg[a],node.body(a)) if a in reg else None)
          for a,sites in sorted(found.items())}
    print("Stable quicksort: path locations",len(loc),"FDEs",len(rows),"registered",sum(a in reg for a in found))
    print("Missing exact registration",*[hex(a) for a in found if a not in reg])
    print("By status",Counter("open" if not v["registration"] else
              "partial" if v["registration"].get("fixed_diff") or v["registration"].get("extent_mismatch")
              else "qualified" for v in rows.values()))
    still=[]
    owners={}
    for _,a,end,length,tier,files,classes,callers in old:
        b=int(a,16)
        assert node.frames[b]["end"]==int(end,16)
        if b in reg:
            w=reg[b]
            owners[a]=[w["id"],w.get("dependency") or w["component"]]
        else:
            still.append([a,end,tier,files,classes])
    print("Historical core leads",len(old),"registered",len(owners),"no exact extent",len(still),
          Counter(r[2] for r in still))
    return dict(target_sha256=SHA,locations=loc,rows=rows,core_ledger_sha256=digest(table.read_bytes()),
                old_core_registrations=owners,old_core_unregistered=still)

if __name__=="__main__":
    assert __debug__
    path=HERE/"quicksort.json"
    data=(json.dumps(run(),sort_keys=True,separators=(",",":"))+"\n").encode()
    if sys.argv[1:]==["--write"]:
        path.write_bytes(data)
    else:
        assert not sys.argv[1:] and data==path.read_bytes()
