"""Strict pass. Do not read the entire interval between the flanking tables."""
from argparse import ArgumentParser
from collections import Counter
import json
import math
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
GROUP=Path("research/work-items/RE-009-i3910-raygroup43")
_path=sys.path.copy()
sys.path.insert(0,str(GROUP))
from mask import Mask,load,TARGET,DIGEST,check,one,word,sha
from positions import positions
from graph import placement
sys.path[:]=_path

PIN="045ff22652200adbe58d2fdbd4671015b3dd67c5d440b80346219373d3c730cd"


def data(x):
    return x if isinstance(x,bytes) else (json.dumps(x,sort_keys=True,indent=2)+"\n").encode()


def store(name,x,write=False):
    raw=data(x)
    if write:
        (HERE/name).write_bytes(raw)
    check((HERE/name).read_bytes()==raw,"changed "+name)
    print(sha(raw),name)


def profiles():
    raw=(HERE/"profiles.json").read_bytes()
    check(sha(raw)==PIN,"compiler records")
    return json.loads(raw)


def sequence(src):
    u=one(src["units"])
    check([r["lsda_index"] for r in u["items"]]==u["tables"],"object order")
    check([r["text_index"] for r in u["items"]]==sorted(r["text_index"] for r in u["items"]),
          "compiler order")
    return u["items"]


def extra_bank(bank):
    # Only nonparticipating definitions with one drop and a 20-byte table.
    # Reserve the one-item fields helper as a visible member of the next family.
    fingerprints={}
    for name,profile in bank.items():
        extra=[]
        for obj in sequence(profile):
            if len(obj["lsda"])!=40 or obj["kind"]=="fields" and len(obj["body"])==2*161:
                continue
            key=(obj["kind"],len(obj["body"])//2)
            check(sum("drop_in_place" in sym for off,sym,k,d in obj["fields"])==1,"extra cleanup")
            check(fingerprints.setdefault(key,obj["lsda"])==obj["lsda"],"unstable table")
            extra.append(key)
        if name=="extended16":
            check(Counter(extra)=={("group",300):50,("group",181):1,("fields",272):1},"extra bank")
    check(len(fingerprints)==len(set(fingerprints.values()))==3,"ambiguous type")
    return {f"{kind}-{n}":v for (kind,n),v in sorted(fingerprints.items())}


def image_record(f,base,fr):
    f.seek(fr-base)
    n=word(f.read(4))+4
    f.seek(fr-base)
    return f.read(n)


def fde(raw,pc,fr,cie,address):
    obj=bytearray(raw)
    check(obj[16:21]==b"\x04"+bytes(4) and obj[8:12]==bytes(4),"FDE input")
    struct.pack_into("<Ii",obj,4,fr+4-cie,pc-fr-8)
    struct.pack_into("<i",obj,17,address-fr-17)
    return bytes(obj)


def pack(rows,start):
    out=[]
    for row in rows:
        out.append(start)
        start+=row["size"]
    return out


def forecast(fill):
    v=Mask(fill)
    models,graph=placement(v)
    old=load("objects.json")
    sections=old["sections"]
    bank=profiles()
    seeds=extra_bank(bank)
    recs=positions(v)
    gap=one(g for g in recs["exterior_gaps"] if any(recs["rows"][pc]["lsda_gap"] for pc in g["subjects"]))
    subjects=gap["subjects"]
    check(len(subjects)==8 and set(subjects)=={a for a,m in models.items() if m["payload"]=="large"},
          "subject scope")
    cie=one({recs["rows"][p]["cie"] for p in subjects})
    compiled={a:sections[str(one(i for i,m in enumerate(old["models"]) if m==models[a]))] for a in subjects}
    # Check every complete object for the joint profile, including both new
    # member families. The mangled names are not used to rank target addresses.
    rows={}
    primary={}
    raw_order={}
    for label,profile in bank.items():
        unit=sequence(profile)
        rank=[]
        for r in unit:
            body=bytes.fromhex(r["body"])
            if r["lsda"] in seeds.values():
                continue
            if r["kind"]=="group":
                pc=one(a for a,m in models.items() if m["body"]==r["body"])
                orig=compiled[pc]
                check(r["cie"]==orig["cie"] and r["lsda"]==orig["lsda"] and
                      r["fde"][16:]==orig["fde"][16:] and
                      [x[:1]+x[2:] for x in orig["fields"]]==[x[:1]+x[2:] for x in r["fields"]],
                      "compiler mismatch")
            else:
                pc=one(v.matches(body,[o for o,s,k,d in r["fields"]]))
                for o,s,k,d in r["fields"]:
                    dest=pc+o+word(v.at(pc+o,4))-d
                    check(k==4 and d==-4 and dest==(graph["local"] if "drop_in_place" in s
                          else v.plt["_Unwind_Resume"]),"external helper cleanup")
            rank.append(pc)
            value=dict(start=pc,kind=r["kind"],body_sha256=sha(body),
                       size=len(r["lsda"])//2,lsda=r["lsda"])
            check(rows.setdefault(pc,value)==value,"profile disagreement")
            primary.setdefault(pc,r)
        check(len(rank)==17 and set(rank[:8])==set(subjects),"mixed compiler families")
        raw_order[label]=rank
    peers=sorted(set(rows)-set(subjects))
    check(peers[0]==gap["pc_after"] and len(peers)==9,"missing adjacent fields")
    aligned=lambda size:(size+3)&~3
    def lsda_extent(x):
        b=bytes.fromhex(x)
        check(b[:3]==b"\xff\xff\x01" and b[3]<128 and aligned(b[3]+4)==len(b)
              and not any(b[4+b[3]:]),"Rust LSDA padding")
        return 4+b[3]
    for pc,r in rows.items():
        r["parsed"]=lsda_extent(r["lsda"])
    with TARGET.open("rb") as f:
        elf=ELFFile(f)
        eh=elf.get_section_by_name(".eh_frame")
        hdr=elf.get_section_by_name(".eh_frame_hdr")
        ex=elf.get_section_by_name(".gcc_except_table")
        base=eh["sh_addr"]-eh["sh_offset"]
        xb=ex["sh_addr"]-ex["sh_offset"]
        hb=hdr["sh_addr"]
        starts=sorted(set(v.starts)|set(v.excluded))
        frames={}
        for p,fr in sorted(v.starts.items(),key=lambda t:t[1]):
            f.seek(fr-base)
            prefix=f.read(21)
            if fr+4-word(prefix,4)==cie:
                check(prefix[16]==4,"LSDA encoding")
                addr=fr+17+word(prefix,17)
                check(addr%4==0 and ex["sh_addr"]<=addr<ex["sh_addr"]+ex["sh_size"],"external LSDA")
                frames[p]=[fr,addr]
        pcs=list(frames)
        reversals=sum(p>=q or frames[p][1]>=frames[q][1] for p,q in zip(pcs,pcs[1:]))
        check(reversals==0,"backward frame order")
        previous=gap["pc_before"]
        i=pcs.index(previous)
        check(pcs[i+1:i+10]==peers,"peer order")
        # Simple external LSDA with exact call-site length in a single ULEB byte.
        f.seek(frames[previous][1]-xb)
        tag=f.read(4)
        check(tag[:3]==b"\xff\xff\x01" and tag[3]<128,"left bound")
        end=frames[peers[0]][1]
        begin=frames[previous][1]+aligned(4+tag[3])
        def outside(a,n):
            check(a+n<=begin or a>=end,"attempted hole read")
            f.seek(a-xb)
            return f.read(n)
        left=outside(frames[previous][1],begin-frames[previous][1])
        check(not any(left[4+tag[3]:]),"left padding")
        collisions=[]
        edge_records=[]
        for j,p in enumerate(peers):
            fr,addr=frames[p]
            raw=fde(bytes.fromhex(primary[p]["fde"]),p,fr,cie,addr)
            check(raw==image_record(f,base,fr),"external complete FDE")
            n=rows[p]["size"]
            check(outside(addr,n).hex()==rows[p]["lsda"],"external complete LSDA")
            q=pcs[i+j+2]
            following=frames[q][1]
            check(addr+n<=following,"overlapping exterior")
            if addr+n!=following:
                extra=outside(addr+n,following-addr-n)
                role=one(k for k,v0 in seeds.items() if v0==extra.hex())
                collisions.append(dict(after=p,before=q,address=addr+n,role=role,bytes=extra.hex()))
            edge_records.append(dict(**rows[p],fde=fr,at=addr,next=following,
                                     forward=addr+n,reverse=following-n))
        check(len(collisions)==1 and collisions[0]["role"]=="fields-272","peer counterexample")
        subjects_out=[]
        for pc in subjects:
            fr=recs["rows"][pc]["fde"]
            idx=hb+12+8*starts.index(pc)
            ih=struct.pack("<ii",pc-hb,fr-hb)
            no_ptr=bytes.fromhex(recs["rows"][pc]["predicted"])
            check(no_ptr==fde(bytes.fromhex(compiled[pc]["fde"]),pc,fr,cie,fr+17),"empty pointer")
            subjects_out.append(dict(**rows[pc],fde=fr,zeroed=no_ptr.hex(),index=idx,header=ih.hex()))
    used=sum(r["size"] for r in subjects_out)
    spare=end-begin-used
    check(spare>0 and spare%20==0,"compiler footprint")
    n=len(subjects_out)
    return dict(target_sha256=DIGEST,profiles_sha256=PIN,sub=subjects_out,begin=begin,end=end,used=used,
                spare=spare,sites=len(pcs),reversals=reversals,unlinked=collisions,
                graph_drop=graph["local"],peers=edge_records,compiler_orders=raw_order,seeds=seeds,
                left_pc=previous,left=left.hex(),cie=cie,
                contiguous=[pack(subjects_out,begin+4*d) for d in range(1+spare//4)],
                predictions=dict(left=pack(subjects_out,begin),right=pack(subjects_out,end-used)),
                aligned_layouts=math.comb(spare//4+n,n),twenty_layouts=math.comb(spare//20+n,n),
                arbitrary_orders=math.factorial(n))


if __name__=="__main__":
    ap=ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    a=forecast(0)
    check(forecast(204)==a,"redaction fill")
    print("exterior ordered",a["sites"],"reversals",a["reversals"])
    print("hole",hex(a["begin"]),hex(a["end"]),"used",a["used"],"spare",a["spare"])
    print("unknown placements",a["aligned_layouts"],"at 20-byte steps",a["twenty_layouts"],
          "contiguous",len(a["contiguous"]))
    print("exterior counterexample",a["unlinked"])
    for k,v in a["predictions"].items():
        print(k," ".join(map(hex,v)))
    store("bounds.json",a,args.write)
