"""Predict 25 shared-terminal operands. No history, measured operands or unwind records."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
RAY=Path("research/work-items/RE-009-i3910-raywave42")
sys.path.insert(0,str(RAY))
from hidden import View,check,sha,DIGEST,load
from population import catalogue
from twin import indirect
from cohort import cohort,profiles
from writers import collect
sys.path.pop(0)


def write_or_verify(name,data,write):
    raw=data if isinstance(data,bytes) else (json.dumps(data,sort_keys=True,indent=2)+"\n").encode()
    if write:
        (HERE/name).write_bytes(raw)
    check((HERE/name).read_bytes()==raw,"changed "+name)
    print(sha(raw),name)


PINS={"queries.json":"d72a4feb3be1bb8ca8f858f07795c09ae1f8af34dcfa0d15fa941edfd9634115",
      "objects.json":"3821de313bafa903cbf15da030a24017edc0f8b02c759e65c80c6977afccd5cd",
      "forecast.json":"84bed9d264a2a5f70ffe8b237bf990825b678a3cb09d0e41a93a387d768ac200"}
ORDER="c0f910b9c3422b1db40ccc9ac83ed92e60d40372fd8e3d85fe69c762abb012a7"
PAIR=(0x141b9b0,0x141a020)


def forecast(fill):
    for name,digest in PINS.items():
        check(sha((RAY/name).read_bytes())==digest,"prior prediction pin")
    check(sha((HERE/"order.json").read_bytes())==ORDER,"compiler output pin")
    queries=load("queries.json")
    sizes={q["start"]:q["size"] for q in queries}
    v=View(sizes,fill)
    rejected=0
    for p,n in sizes.items():
        check(p not in v.sizes and p not in v.starts,"hidden extent")
        for addr,length in ((p-1,2),(p,1),(p+n-1,2)):
            try:
                v.at(addr,length)
            except ValueError:
                rejected+=1
            else:
                raise ValueError("hidden text read")
    old=load("forecast.json")
    rows={x["start"]:x for x in old["records"]}
    check(set(rows)==set(sizes) and old["sha256"]==DIGEST,"forecast identity")
    tables=catalogue(v,sizes)
    scope={}
    for p,r in rows.items():
        for f in r["fields"]:
            if f.get("terminal")!=[list(PAIR)]:
                continue
            check(f["target"] is None and f["kind"]==2 and f["addend"]==-4 and
                  f["role"] in ("leaf0","leaf1"),"unresolved key PC32")
            d=f["candidates"]
            check(len(set(d))==len(d)>1,"alternatives")
            for t in d:
                check(tables[t][:2]==(20,1) and tables[t][4]==0 and
                      tuple(indirect(v,a) for a in tables[t][2:4])==PAIR,"terminal methods")
            scope[p,f["offset"]]=d
    check(len(scope)==25 and len({p for p,k in scope})==24,"scope")
    obj=load("objects.json")
    wanted={p for p,k in scope}
    models={q["start"]:(q["family"],obj[q["family"]][str(q["model"])]["model"])
            for q in queries if q["start"] in wanted}
    compiler=profiles(json.loads((HERE/"order.json").read_bytes()),models)
    options,groups=cohort(v,tables,sizes,rows,scope)
    planned,evidence=collect(v,tables,scope,options)
    for r in planned:
        r["kind"],r["addend"]=2,-4
        disp=r["target"]-4-r["start"]-r["offset"]
        r["predicted"]=struct.pack("<i",disp).hex()
    report=dict(sha256=DIGEST,inputs=PINS,order=ORDER,terminal=PAIR,
                methods={t:tables[t] for d in scope.values() for t in d},records=planned)
    proof=dict(sha256=DIGEST,rejected_reads=rejected,groups=groups,
               compiler=compiler,writers=evidence)
    return report,proof


if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("--write",action="store_true")
    args=a.parse_args()
    report,proof=forecast(0)
    check((report,proof)==forecast(0xcc),"redaction fill influenced prediction")
    print("hidden",58,45515,"fills 00 cc","rejected reads per fill",proof["rejected_reads"])
    for r in proof["groups"]:
        print("length",hex(r["length"]),"cohort",len(r["pcs"]),"required",len(r["required"]),
              "paths",r["paths"],"held-out",dict(r["controls"]["totals"]))
    print("predictions",dict(Counter(r["proof"] for r in report["records"])))
    for r in report["records"]:
        print(hex(r["start"]),r["offset"],r["name"],r["role"],r["proof"],
              len(r["choices"]),len(r["ordered"]),hex(r["target"]),r["predicted"])
    write_or_verify("forecast.json",report,args.write)
    write_or_verify("exterior.json",proof,args.write)
