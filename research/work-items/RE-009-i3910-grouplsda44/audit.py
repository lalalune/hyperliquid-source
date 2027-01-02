"""Check both registry indexes and all shards after prediction and scoring."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
import json
from bounds import HERE,DIGEST,check,one,store,sha


def audit():
    proposal=json.loads((HERE/"placements.json").read_bytes())
    wanted=[]
    for row in proposal["records"]:
        for sec,x,y in ((".eh_frame_hdr","index","header"),(".eh_frame","fde","predicted"),
                        (".gcc_except_table","address","lsda")):
            raw=bytes.fromhex(row[y])
            wanted.append((sec,row[x],row[x]+len(raw),raw,row["start"]))
    claims={}
    hits=[]
    inspected=Counter()
    for index in ("research/data-windows.json","research/byte-windows.json"):
        root=json.loads(Path(index).read_bytes())
        check(root["targets"]["node115"]["sha256"]==DIGEST,"registry target")
        for shard in [index]+root.get("shards",[]):
            record=root if shard==index else json.loads(Path(shard).read_bytes())
            for w in record.get("data_windows",[]):
                if w["target"]!="node115":
                    continue
                inspected[index]+=1
                a,n=w["address"],w["size"]
                for sec,lo,hi,expected,pc in wanted:
                    if hi<=a or a+n<=lo:
                        continue
                    check(w["section"]==sec and a<=lo<hi<=a+n and w["component"]=="abci",
                          "partial or foreign coverage")
                    d=w["source"]
                    check(d["encoding"]=="binary" and d["length"]==n and not w.get("relocations"),
                          "expected raw registration")
                    with Path(d["path"]).open("rb") as f:
                        f.seek(d["offset"])
                        b=f.read(n)
                    check(sha(b)==d["body_sha256"]==w["target_body_sha256"] and
                          b[lo-a:hi-a]==expected,"raw data conflict")
                    key=w["id"]
                    claims[key]=dict(section=sec,address=a,size=n,owner=w["component"],
                                     shard=shard,source=d,evidence=w["evidence"])
                    hits.append([pc,sec,lo,hi,key])
    check(len(hits)==len(set((r[0],r[1]) for r in hits))==len(wanted),"missing or duplicate coverage")
    total=sum(n["size"] for n in claims.values())
    check(total==sum(b-a for _,a,b,_,_ in wanted)==1312,"boundaries")
    print("overlap",len(hits),"slices in",len(claims),"prior records",total,"bytes")
    print("new registrations",0)
    return dict(target_sha256=DIGEST,claims=claims,hits=sorted(hits),new_bytes=0)


if __name__=="__main__":
    ap=ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    store("overlap.json",audit(),args.write)
