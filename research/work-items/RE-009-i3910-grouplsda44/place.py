"""Use only whole, disjoint nonparticipant witnesses and the strict first bounds."""
from argparse import ArgumentParser
from collections import Counter
import json

from bounds import HERE,check,sha,store
from forecast import FIRST,forecast


def place(q,external):
    bank={**q["seeds"]}
    by_value={v:k for k,v in bank.items()}
    hits=[]
    for z in external:
        label=by_value.setdefault(z["raw"],"external-"+sha(bytes.fromhex(z["raw"])))
        bank[label]=z["raw"]
        hits.append((z["address"],label))
    res=forecast({**q,"seeds":bank},hits)
    return dict(**res,types=bank)


if __name__=="__main__":
    ap=ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    raw=(HERE/"bounds.json").read_bytes()
    check(sha(raw)==FIRST,"first forecast")
    res=place(json.loads(raw),json.loads((HERE/"external.json").read_bytes()))
    print("positive incompatible tables",len(res["positive"]),"of",
          len(res["types"]),"candidate types")
    print("conflicting overlaps",len(res["disjoint"]))
    print("ordered layouts",res["rank_constraint"],"arbitrary order",res["arbitrary_order"])
    print("remaining layouts after one deletion",dict(Counter(z[1] for z in res["leave_one"])))
    for r in res["records"]:
        print(hex(r["start"]),r["size"],hex(r["address"]) if "address" in r else len(r["choices"]),
              r.get("encoded"),len(r["ignoring_order"]))
    store("placements.json",res,args.write)
