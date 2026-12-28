"""Separate preparatory step to remove native records. No artifact or table inputs."""
from pathlib import Path
import argparse
import hashlib
import json

P=Path(__file__).resolve().parent
ITEM=Path("research/work-items")
LOAD=("maps","lists","sets","shapes","enums","groups")
sha=lambda b:hashlib.sha256(b).hexdigest()


def models(where):
    out={}
    for family in LOAD:
        path=ITEM/f"RE-002-node115-elf-root-{family}"/"records.json"
        out[family]=json.loads(path.read_bytes())["models"]
    ctor=ITEM/"RE-002-node115-elf-root-constructors"/"records.json"
    out["constructors"]=json.loads(ctor.read_bytes())["objects"]
    data=json.dumps(out,sort_keys=True,separators=(",",":")).encode()
    where.write_bytes(data)
    return sha(data)


def objects(where):
    obj={k:json.loads((where/f"{k}.json").read_bytes()) for k in LOAD if k!="groups"}
    return json.dumps(obj,sort_keys=True,indent=2).encode()+b"\n"


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("projection",type=Path)
    parser.add_argument("--builds",nargs=2,type=Path)
    parser.add_argument("--store",action="store_true")
    args=parser.parse_args()
    digest=models(args.projection)
    if args.builds:
        a,b=map(objects,args.builds)
        if a!=b:
            raise ValueError("unstable compiler sections")
        if args.store:
            (P/"objects.json").write_bytes(a)
            (P/"projection.sha256").write_text(digest+"\n", encoding="utf-8")
        if (P/"objects.json").read_bytes()!=a:
            raise ValueError("compiler bank")
        print("two fresh Linux builds agree",sha(a))
    if (P/"projection.sha256").read_text(encoding="utf-8").strip()!=digest:
        raise ValueError("model projection")
    print("compiler models only",digest)
