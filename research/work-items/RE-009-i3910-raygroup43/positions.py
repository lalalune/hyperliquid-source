"""Retrospective frame-placement check from exterior neighbour extents only."""
import argparse
from collections import Counter
from elftools.elf.elffile import ELFFile
import struct

from mask import Mask,TARGET,DIGEST,check,load,one,save,word


def positions(v):
    objects=load("objects.json")
    models=objects["models"]
    sections=objects["sections"]
    compiled={a:sections[str(one(i for i,m in enumerate(models) if 2*n==len(m["body"])))]
              for a,n in v.sub.items()}
    rows={}
    spans=[]
    with TARGET.open("rb") as f:
        sec=ELFFile(f).get_section_by_name(".eh_frame")
        def head(addr):
            f.seek(sec["sh_offset"]+addr-sec["sh_addr"])
            length,dist=struct.unpack("<II",f.read(8))
            return addr+length+4,addr+4-dist
        ordered=sorted((addr,a) for a,addr in v.starts.items())
        for (lo,p),(hi,q) in zip(ordered,ordered[1:]):
            cur,cie=head(lo)
            if cur>=hi or not any(p<a<q for a in v.sub):
                continue
            check(cie==head(hi)[1],"inconsistent exterior CIE")
            starts=sorted(a for a in v.sub if p<a<q)
            spans.append(dict(pc_before=p,pc_after=q,fde_before=lo,fde_after=hi,
                              start=cur,length=hi-cur,subjects=starts))
            for a in starts:
                raw=bytearray.fromhex(compiled[a]["fde"])
                check(a not in rows and word(raw)+4==len(raw) and word(raw,8)==0 and
                      word(raw,12)==v.sub[a] and raw[16] in (0,4),"unfit Rust FDE")
                struct.pack_into("<Ii",raw,4,cur+4-cie,a-cur-8)
                if raw[16]:
                    check(raw[17:21]==bytes(4),"LSDA placeholder")
                rows[a]=dict(start=a,fde=cur,cie=cie,lsda_gap=raw[16],predicted=raw.hex())
                cur+=len(raw)
            check(cur==hi,"neighbour gap not tiled by compiler records")
    check(len(spans)==4 and set(rows)==set(v.sub),"scope")
    return dict(target_sha256=DIGEST,exterior_gaps=spans,rows=rows)


if __name__=="__main__":
    ap=argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    a=positions(Mask(0))
    b=positions(Mask(0xcc))
    check(a==b,"changed placement")
    print("exterior gaps",[r["length"] for r in a["exterior_gaps"]])
    print("unresolved LSDA address bytes",sum(x["lsda_gap"] for x in a["rows"].values()))
    print(save("positions.json",a,args.write),"positions.json")
