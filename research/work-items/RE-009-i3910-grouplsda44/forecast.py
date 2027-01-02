"""Only a compiler projection, flanking records and positive nonparticipant matches."""
from argparse import ArgumentParser
from collections import Counter
from functools import lru_cache
import json
import struct

from bounds import HERE,check,sha,store
FIRST="094828eb2c82c2d1631ef98f461ebf63f09c5ddd1d2d93d2e5a73d4eb477b3ed"


def solve(rows,begin,end,occupied,ordered=True):
    """Place whole records anywhere on the 4-byte grid, allowing arbitrary unused space."""
    check(begin%4==0 and end%4==0 and begin<=end,"alignment")
    A=len(rows)
    occupied=set(occupied)
    n=(end-begin)//4
    units=[r["size"]//4 for r in rows]
    check(all(r["size"]%4==0 and r["size"] for r in rows),"compiler size")
    vacancies=[0]*(n+1)
    free=[0]*(n+1)
    for i in range(n-1,-1,-1):
        fixed=begin+4*i in occupied
        vacancies[i]=vacancies[i+1]+int(not fixed)
        free[i]=0 if fixed else 1+free[i+1]
    @lru_cache(None)
    def size(bits):
        return sum(units[i] for i in range(A) if bits&(1<<i))
    def advance(pos,bits):
        if pos>=n:
            return
        if vacancies[pos+1]>=size(bits):
            yield None,pos+1,bits
        for i,w in enumerate(units):
            if bits&(1<<i):
                if free[pos]>=w:
                    yield i,pos+w,bits^(1<<i)
                if ordered:
                    break

    @lru_cache(None)
    def count(pos,bits):
        if not bits:
            return 1
        if vacancies[pos]<size(bits):
            return 0
        return sum(count(j,b) for _,j,b in advance(pos,bits))

    root=(0,(1<<A)-1)
    total=count(*root)
    labels=[set() for _ in rows]
    pending=[root]
    seen=set()
    while pending:
        state=pending.pop()
        if state in seen:
            continue
        seen.add(state)
        pos,bits=state
        if not bits or not count(pos,bits):
            continue
        for i,j,b in advance(pos,bits):
            if count(j,b):
                if i is not None:
                    labels[i].add(begin+pos*4)
                pending.append((j,b))
    return total,[sorted(x) for x in labels]


def support(q,hits):
    begin,end=q["begin"],q["end"]
    selected=[]
    occupied=set()
    for x,k in hits:
        if begin<=x<end:
            raw=bytes.fromhex(q["seeds"][k])
            check(x%4==0 and x+len(raw)<=end,"partial witness")
            run=set(range(x,x+len(raw),4))
            check(not run&occupied,"overlap")
            selected.append((x,k))
            occupied.update(run)
    return selected,occupied


def disjoint(q):
    # Any aligned overlap between a participating compiler table and one of
    # the three external templates has a byte conflict in the overlap itself.
    cases=[]
    for role,value in q["seeds"].items():
        x=bytes.fromhex(value)
        for r in q["sub"]:
            y=bytes.fromhex(r["lsda"])
            for d in range(4-len(x),len(y),4):
                stop=min(len(y),d+len(x))
                diff=[j for j in range(max(0,d),stop) if x[j-d]!=y[j]]
                check(diff,"ambiguous compiler fingerprint")
                cases.append([role,r["start"],d,len(diff)])
    return cases


def forecast(q,hits):
    begin,end=q["begin"],q["end"]
    rows=q["sub"]
    clashes=disjoint(q)
    used,occupied=support(q,hits)
    no_hits,raw=solve(rows,begin,end,set())
    check(no_hits==q["aligned_layouts"],"alignment count")
    n,possible=solve(rows,begin,end,occupied)
    unordered,alt=solve(rows,begin,end,occupied,False)
    check(n>0 and unordered>=n,"inconsistent witnesses")
    without=[]
    for i,hit in enumerate(used):
        _,smaller=support(q,used[:i]+used[i+1:])
        count,labs=solve(rows,begin,end,smaller)
        check(count>=n,"lost paths after removing witness")
        without.append([hit,count,[len(x) for x in labs]])
    plans=[]
    for r,choices,other in zip(rows,possible,alt,strict=True):
        row=dict(**r,choices=choices,ignoring_order=other)
        if len(choices)==1:
            address=choices[0]
            fde=bytearray.fromhex(r["zeroed"])
            struct.pack_into("<i",fde,17,address-r["fde"]-17)
            row.update(address=address,encoded=fde[17:21].hex(),predicted=fde.hex())
        plans.append(row)
    return dict(target_sha256=q["target_sha256"],bounds=FIRST,records=plans,
                rank_constraint=n,arbitrary_order=unordered,positive=used,disjoint=clashes,
                leave_one=without,no_positive=no_hits)


if __name__=="__main__":
    ap=ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    b=(HERE/"bounds.json").read_bytes()
    check(sha(b)==FIRST,"strict forecast")
    answers=forecast(json.loads(b),json.loads((HERE/"witnesses.json").read_bytes()))
    print("positive seeds",dict(Counter(k for a,k in answers["positive"])))
    print("proved conflicting overlaps",len(answers["disjoint"]))
    print("ordered layouts",answers["rank_constraint"],"unordered",answers["arbitrary_order"])
    for r in answers["records"]:
        print(hex(r["start"]),r["size"],len(r["choices"]),"possibilities",
              hex(r["address"]) if "address" in r else "-")
    store("forecast.json",answers,args.write)
