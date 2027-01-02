"""Hiding step only. Emit *positive* matches for unrelated compiler sections.

This process sees the eight pointers only to exclude their entire addressed
ranges from its read operations. The solver does not import this file.
"""
from argparse import ArgumentParser
from hashlib import file_digest
import json

from bounds import HERE,DIGEST,TARGET,ELFFile,check,sha,store,word

FIRST="094828eb2c82c2d1631ef98f461ebf63f09c5ddd1d2d93d2e5a73d4eb477b3ed"


def project():
    raw=(HERE/"bounds.json").read_bytes()
    check(sha(raw)==FIRST,"initial forecast")
    bounds=json.loads(raw)
    with TARGET.open("rb") as f:
        check(file_digest(f,"sha256").hexdigest()==DIGEST,"artifact")
        f.seek(0)
        elf=ELFFile(f)
        eh=elf.get_section_by_name(".eh_frame")
        ex=elf.get_section_by_name(".gcc_except_table")
        base=ex["sh_addr"]
        end=base+ex["sh_size"]
        deny=[]
        for row in bounds["sub"]:
            ptr=row["fde"]+17
            f.seek(eh["sh_offset"]+ptr-eh["sh_addr"])
            a=ptr+word(f.read(4))
            deny.append((a,a+row["size"]))
        # No body or LSDA bytes from the withheld methods are read here.
        # Do not export offsets of holes, negative hits or neighboring bytes.
        hits=set()
        pos=base
        for start,stop in sorted(deny)+[(end,end)]:
            check(pos<=start<=stop<=end,"invalid redaction")
            f.seek(ex["sh_offset"]+pos-base)
            data=f.read(start-pos)
            for role,seed in bounds["seeds"].items():
                marker=bytes.fromhex(seed)
                i=data.find(marker)
                while i>=0:
                    if (pos+i)%4==0:
                        hits.add((pos+i,role))
                    i=data.find(marker,i+1)
            pos=stop
    return sorted(hits)


if __name__=="__main__":
    ap=ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    claims=project()
    print("positive nonparticipant witnesses in entire exception section",len(claims))
    store("witnesses.json",claims,args.write)
