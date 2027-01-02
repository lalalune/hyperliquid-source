"""Additional external witnesses. Emit only whole tables with incompatible layouts."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import file_digest
import json
import re
import sys
from bounds import HERE,TARGET,DIGEST,ELFFile,check,store,word,sha
from forecast import FIRST
sys.path.insert(0,"tools")
from unwind_compare_115 import parse_lsda


def separate(seed,raw):
    for d in range(4-len(seed),len(raw),4):
        start=max(0,d)
        stop=min(len(raw),d+len(seed))
        if seed[start-d:stop-d]==raw[start:stop]:
            return False
    return True


def single(sites):
    # Exactly the three-site cleanup shape of the extra group specializations.
    if len(sites)!=3:
        return False
    (a,b,c,d),(e,f,g,h),(i,j,k,l)=sites
    return a==c==d==h==k==l==0 and b==e>0 and f==8 and i==e+f and i<=g<i+j


def parse(data,i):
    try:
        record=parse_lsda(data,i,len(data),lambda field,value:value)
    except (IndexError,ValueError):
        return None
    n=len(record["raw"])
    width=(n+3)&~3
    if i+width>len(data) or any(data[i+n:i+width]):
        return None
    return data[i:i+width],record


def entries(data,base):
    for m in re.finditer(b"\xff(?:\xff\x01|\x9b)",data):
        i=m.start()
        if (base+i)%4==0:
            rec=parse(data,i)
            if rec:
                yield base+i,*rec


def positives(q,blind):
    compiled=[bytes.fromhex(r["lsda"]) for r in q["sub"]]
    for v in q["seeds"].values():
        check(single(parse(bytes.fromhex(v),0)[1]["sites"]),"inactive shape")
    begin,end=q["begin"],q["end"]
    with TARGET.open("rb") as f:
        check(file_digest(f,"sha256").hexdigest()==DIGEST,"artifact")
        f.seek(0)
        elf=ELFFile(f)
        ex=elf.get_section_by_name(".gcc_except_table")
        base=ex["sh_addr"]
        limit=base+ex["sh_size"]
        def part(lo,hi):
            f.seek(ex["sh_offset"]+lo-base)
            return f.read(hi-lo)
        donors={}
        for lo,hi in ((base,begin),(end,limit)):
            for pc,b,info in entries(part(lo,hi),lo):
                donors.setdefault(b,pc)
        omit=[]
        if blind:
            eh=elf.get_section_by_name(".eh_frame")
            for r in q["sub"]:
                field=r["fde"]+17
                f.seek(eh["sh_offset"]+field-eh["sh_addr"])
                addr=field+word(f.read(4))
                omit.append((addr,addr+r["size"]))
        start=begin
        hits=[]
        for a,b in sorted(omit)+[(end,end)]:
            check(start<=a<=b<=end,"omissions")
            for x,raw,r in entries(part(start,a),start):
                if not all(separate(raw,original) for original in compiled):
                    continue
                if raw in donors or single(r["sites"]):
                    hits.append(dict(address=x,raw=raw.hex(),donor=donors.get(raw),
                                     single=single(r["sites"]),sites=r["sites"]))
            start=b
    return hits


if __name__=="__main__":
    ap=ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    raw=(HERE/"bounds.json").read_bytes()
    check(sha(raw)==FIRST,"first bounds")
    hits=positives(json.loads(raw),True)
    print("independent duplicates",sum(x["donor"] is not None for x in hits))
    print("one cleanup",sum(x["single"] for x in hits))
    print("widths",dict(Counter(len(x["raw"])//2 for x in hits)))
    store("external.json",hits,args.write)
